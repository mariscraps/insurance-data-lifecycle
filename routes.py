"""Маршруты веб-приложения и разграничение прав по ролям."""

from functools import wraps
from datetime import datetime
import hashlib
import math

from flask import Response, abort, flash, g, redirect, render_template, request, session, url_for
import csv
import io
import json
import mimetypes
import uuid
from pathlib import Path
from werkzeug.utils import secure_filename
from flask import send_file
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.exceptions import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from extensions import db
from models import (
    AuditLog,
    Dataset,
    LifecycleRequest,
    MetricSnapshot,
    StorageMetricSetting,
    StorageRule,
    User,
)
from security import encrypt_file, read_file
from services import (
    CATEGORY_DEPARTMENTS,
    DATA_CATEGORIES,
    DATA_DEPARTMENTS,
    calculate_cost,
    calculate_metrics,
    dataset_size_bytes,
    apply_retention_policies,
    import_managed_file,
    make_backup,
    reconcile_managed_files,
    redundancy_candidates,
    restore_backup,
    save_document,
    store_metric_snapshot,
    sync_demo_files,
    trend_points,
    verify_backup,
    volume_distributions,
)
from time_utils import format_local_time, utc_now


def register_routes(app):
    def current_user():
        return User.query.filter_by(email=session.get("user_email")).first()

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user():
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def roles(*allowed):
        def decorator(view):
            @wraps(view)
            @login_required
            def wrapped(*args, **kwargs):
                if current_user().role not in allowed:
                    flash("У вашей роли нет права выполнять эту операцию.", "error")
                    return redirect(url_for("dashboard"))
                return view(*args, **kwargs)
            return wrapped
        return decorator

    def get_entity_or_404(model, entity_id):
        entity = db.session.get(model, entity_id)
        if entity is None:
            abort(404)
        return entity

    @app.context_processor
    def inject_user():
        if getattr(g, "rendering_error_page", False):
            return {"current_user": None}
        return {"current_user": current_user()}

    def audit(action, entity, details=""):
        user = current_user()
        db.session.add(AuditLog(user_email=user.email if user else "system", action=action, entity=entity, details=details))
        db.session.commit()

    def managed_file_path(dataset):
        if dataset.managed_path is None or dataset.status in ("missing", "deleted"):
            abort(404)
        root = Path(app.config["DATA_FILES_DIR"]).resolve()
        path = (root / dataset.managed_path).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            abort(404)
        if not path.is_file():
            abort(404)
        return path

    def delete_managed_dataset(dataset):
        if dataset.managed_path:
            root = Path(app.config["DATA_FILES_DIR"]).resolve()
            path = (root / dataset.managed_path).resolve()
            try:
                path.relative_to(root)
            except ValueError:
                abort(404)
            if path.is_file():
                path.unlink()
        dataset.status = "deleted"
        dataset.previous_status = None
        db.session.commit()
        save_document(app, dataset)
        audit("Удаление файла администратором", "Dataset", dataset.name)

    def filter_metadata(items, search):
        if not search:
            return items
        needle = search.casefold()

        def searchable_metadata(item):
            return " ".join((
                item.name or "",
                item.description or "",
                item.category or "",
                item.department or "",
                item.file_type or "",
                item.mime_type or "",
                item.owner or "",
                item.source_type or "",
                item.checksum or "",
                item.md5_checksum or "",
                item.status or "",
                str(round(dataset_size_bytes(item) / 1024, 3)),
                str(item.retention_days // 365),
                item.created_at.isoformat() if item.created_at else "",
                item.updated_at.isoformat() if item.updated_at else "",
                item.last_accessed_at.isoformat() if item.last_accessed_at else "",
                str(item.records_count),
            )).casefold()

        return [item for item in items if needle in searchable_metadata(item)]

    def send_dataset_file(dataset, as_attachment):
        path = managed_file_path(dataset)
        mime_type = dataset.mime_type or mimetypes.guess_type(dataset.name, strict=False)[0]
        mime_type = mime_type or "application/octet-stream"
        previewable = mime_type in {
            "application/pdf",
            "text/plain",
            "text/csv",
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/webp",
            "image/bmp",
        }
        attach_response = as_attachment or not previewable
        dataset.last_accessed_at = utc_now()
        db.session.commit()
        save_document(app, dataset)
        audit(
            "Скачивание файла" if attach_response else "Просмотр файла",
            "Dataset",
            dataset.name,
        )
        file_content = io.BytesIO(read_file(path, app)) if dataset.file_encrypted else path
        response = send_file(
            file_content,
            mimetype=mime_type,
            as_attachment=attach_response,
            download_name=dataset.name,
        )
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.errorhandler(413)
    def upload_too_large(_error):
        g.rendering_error_page = True
        return render_template(
            "error.html",
            status_code=_error.code or 413,
            title="Файл слишком большой",
            message="Загружаемый файл превышает установленный лимит 100 МБ.",
            recommendation="Выберите файл меньшего размера и повторите загрузку.",
        ), 413

    @app.errorhandler(HTTPException)
    def handle_http_error(error):
        g.rendering_error_page = True
        messages = {
            400: ("Некорректный запрос", "Проверьте введённые данные и повторите действие."),
            401: ("Требуется авторизация", "Войдите в систему, чтобы продолжить."),
            403: ("Доступ запрещён", "У вашей роли нет разрешения на эту операцию."),
            404: ("Страница не найдена", "Проверьте адрес или вернитесь к доступному разделу."),
            405: ("Действие недоступно", "Для этого адреса такой способ запроса не поддерживается."),
        }
        title, recommendation = messages.get(
            error.code,
            ("Не удалось выполнить запрос", "Проверьте действие и повторите попытку."),
        )
        return render_template(
            "error.html",
            status_code=error.code or 500,
            title=title,
            message="Запрошенная страница или операция недоступна.",
            recommendation=recommendation,
        ), error.code or 500

    @app.errorhandler(500)
    def handle_internal_error(error):
        g.rendering_error_page = True
        try:
            db.session.rollback()
        except SQLAlchemyError:
            app.logger.exception("Could not roll back the failed database transaction")
        original = getattr(error, "original_exception", None)
        if original is not None:
            app.logger.error(
                "Unhandled application error",
                exc_info=(type(original), original, original.__traceback__),
            )
        else:
            app.logger.error("Unhandled application error: %s", error)
        return render_template(
            "error.html",
            status_code=500,
            title="Внутренняя ошибка",
            message="Система не смогла завершить операцию. Данные не следует отправлять повторно, пока не проверен её результат.",
            recommendation="Обновите страницу. Если ошибка повторится, сообщите администратору и укажите время сбоя.",
        ), 500

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = User.query.filter_by(email=request.form.get("email", "").strip().lower()).first()
            if user and check_password_hash(user.password_hash, request.form.get("password", "")):
                session["user_email"] = user.email
                audit("Вход в систему", "Пользователь", user.email)
                return redirect(url_for("dashboard"))
            flash("Неверный адрес электронной почты или пароль.", "error")
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        sync_demo_files(app)
        reconcile_managed_files(app)
        apply_retention_policies(app)
        catalog_datasets = Dataset.query.filter(
            Dataset.managed_path.isnot(None),
            Dataset.status != "deleted",
        ).all()
        all_datasets = [item for item in catalog_datasets if item.status in ("active", "archive")]
        user = current_user()
        scoped_datasets = all_datasets
        scope_user_id = None
        if user.role == "owner":
            scope_user_id = user.id
            scoped_datasets = [item for item in all_datasets if item.owner_id == user.id]

        metrics = calculate_metrics(scoped_datasets)
        snapshot = store_metric_snapshot(app, scope_user_id, scoped_datasets, metrics)
        older_snapshots = (
            MetricSnapshot.query
            .filter_by(scope_user_id=scope_user_id)
            .filter(MetricSnapshot.id != snapshot.id)
            .order_by(MetricSnapshot.created_at.desc())
            .limit(11)
            .all()
        )
        history = sorted(older_snapshots + [snapshot], key=lambda item: item.created_at)
        distributions = volume_distributions(scoped_datasets)
        settings = db.session.get(StorageMetricSetting, 1)
        cost = calculate_cost(
            scoped_datasets,
            settings.price_per_gb_month,
            settings.kwh_per_gb_month,
        )
        scoped_catalog = (
            [item for item in catalog_datasets if item.owner_id == user.id]
            if user.role == "owner"
            else catalog_datasets
        )
        show_users = user.role in ("admin", "auditor")
        show_storage_metrics = user.role in ("owner", "admin", "auditor")
        response = app.make_response(render_template(
            "dashboard.html",
            metrics=metrics,
            cost=cost,
            datasets=scoped_datasets,
            total_users=User.query.count() if show_users else None,
            total_file_count=len(scoped_catalog),
            missing_file_count=sum(item.status == "missing" for item in scoped_catalog),
            categories=distributions["categories"],
            file_types=distributions["types"],
            departments=distributions["departments"],
            trend=trend_points(history),
            owner_dashboard=user.role == "owner",
            show_users=show_users,
            show_storage_metrics=show_storage_metrics,
            storage_settings=settings,
            max_category_size=max(
                (item["size_mb"] for group in distributions.values() for item in group),
                default=0,
            ),
        ))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/datasets")
    @login_required
    def datasets():
        sync_demo_files(app)
        reconcile_managed_files(app)
        apply_retention_policies(app)
        query = Dataset.query.filter(
            Dataset.managed_path.isnot(None),
            Dataset.status.in_(("active", "missing")),
        )
        search = request.args.get("q", "").strip()
        sort = request.args.get("sort", "name")
        category = request.args.get("category", "").strip()
        if category in DATA_CATEGORIES:
            query = query.filter(Dataset.category == category)
        status_filter = request.args.get("status", "").strip()
        if status_filter in ("active", "missing"):
            query = query.filter(Dataset.status == status_filter)
        if sort == "date":
            items = query.order_by(Dataset.last_accessed_at.desc()).all()
        elif sort == "size":
            items = query.order_by(Dataset.size_bytes.desc(), Dataset.size_mb.desc()).all()
        else:
            items = query.order_by(Dataset.name.asc()).all()
        items = filter_metadata(items, search)
        return render_template(
            "datasets.html",
            datasets=items,
            search=search,
            sort=sort,
            category_filter=category,
            status_filter=status_filter,
            categories=DATA_CATEGORIES,
        )

    @app.get("/archive")
    @login_required
    def archive():
        sync_demo_files(app)
        reconcile_managed_files(app)
        apply_retention_policies(app)
        query = Dataset.query.filter(
            Dataset.managed_path.isnot(None),
            Dataset.status == "archive",
        )
        search = request.args.get("q", "").strip()
        category = request.args.get("category", "").strip()
        sort = request.args.get("sort", "name")
        if category in DATA_CATEGORIES:
            query = query.filter(Dataset.category == category)
        if sort == "date":
            archived_datasets = query.order_by(Dataset.last_accessed_at.desc()).all()
        elif sort == "size":
            archived_datasets = query.order_by(Dataset.size_bytes.desc(), Dataset.size_mb.desc()).all()
        else:
            archived_datasets = query.order_by(Dataset.name.asc()).all()
        archived_datasets = filter_metadata(archived_datasets, search)
        return render_template(
            "archive.html",
            datasets=archived_datasets,
            search=search,
            sort=sort,
            category_filter=category,
            categories=DATA_CATEGORIES,
        )

    @app.post("/archive/<int:dataset_id>/restore")
    @roles("admin")
    def restore_archived_dataset(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        if dataset.status != "archive":
            flash("Восстановить можно только архивный файл.", "error")
            return redirect(url_for("archive"))
        dataset.status = "active"
        dataset.previous_status = None
        db.session.commit()
        save_document(app, dataset)
        audit("Восстановление файла из архива", "Dataset", dataset.name)
        flash("Файл восстановлен в активный каталог.", "success")
        return redirect(url_for("archive"))

    @app.post("/archive/<int:dataset_id>/delete")
    @roles("admin")
    def delete_archived_dataset(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        if dataset.status != "archive":
            flash("Удалить из архива можно только архивный файл.", "error")
            return redirect(url_for("archive"))
        delete_managed_dataset(dataset)
        flash("Файл удалён из архива.", "success")
        return redirect(url_for("archive"))

    @app.post("/datasets/<int:dataset_id>/archive")
    @roles("admin")
    def archive_dataset(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        if dataset.status != "active":
            flash("Архивировать можно только активный файл.", "error")
            return redirect(url_for("datasets"))
        dataset.status = "archive"
        dataset.previous_status = None
        db.session.commit()
        save_document(app, dataset)
        audit("Архивирование файла администратором", "Dataset", dataset.name)
        flash("Файл перемещён в архив.", "success")
        return redirect(url_for("datasets"))

    @app.post("/datasets/<int:dataset_id>/admin-delete")
    @roles("admin")
    def admin_delete_dataset(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        if dataset.status == "deleted":
            flash("Файл уже удалён.", "error")
            return redirect(url_for("datasets"))
        delete_managed_dataset(dataset)
        flash("Файл удалён из хранилища.", "success")
        return redirect(url_for("datasets"))

    @app.route("/datasets/new", methods=["GET", "POST"])
    @roles("owner")
    def dataset_new():
        if request.method == "POST":
            uploaded = request.files.get("file")
            category = request.form.get("category", "")
            department = request.form.get("department") or CATEGORY_DEPARTMENTS.get(category, "Не указано")
            description = request.form.get("description", "").strip()
            if uploaded is None or not uploaded.filename:
                flash("Выберите файл для загрузки.", "error")
                return render_template("dataset_form.html", dataset=None, categories=DATA_CATEGORIES, departments=DATA_DEPARTMENTS, department_by_category=CATEGORY_DEPARTMENTS)
            if category not in DATA_CATEGORIES:
                flash("Выберите категорию из списка.", "error")
                return render_template("dataset_form.html", dataset=None, categories=DATA_CATEGORIES, departments=DATA_DEPARTMENTS, department_by_category=CATEGORY_DEPARTMENTS)
            if department not in DATA_DEPARTMENTS:
                flash("Выберите допустимое подразделение.", "error")
                return render_template("dataset_form.html", dataset=None, categories=DATA_CATEGORIES, departments=DATA_DEPARTMENTS, department_by_category=CATEGORY_DEPARTMENTS)
            safe_name = secure_filename(uploaded.filename)
            if not safe_name:
                flash("Имя файла не поддерживается. Переименуйте файл и повторите загрузку.", "error")
                return render_template("dataset_form.html", dataset=None, categories=DATA_CATEGORIES, departments=DATA_DEPARTMENTS, department_by_category=CATEGORY_DEPARTMENTS)
            display_name = Path(uploaded.filename.replace("\\", "/")).name
            owner_directory = Path(app.config["OWNER_UPLOADS_DIR"]) / str(current_user().id)
            owner_directory.mkdir(parents=True, exist_ok=True)
            destination = owner_directory / f"{uuid.uuid4().hex}_{safe_name}"
            uploaded.save(destination)
            storage_rule = StorageRule.query.filter_by(category=category).first()
            dataset = import_managed_file(
                app,
                destination,
                "owner_upload",
                owner=current_user().full_name,
                owner_id=current_user().id,
                retention_days=storage_rule.retention_days if storage_rule else 365,
                description=description,
            )
            encrypt_file(destination, app)
            dataset.file_encrypted = True
            dataset.name = display_name
            dataset.category = category
            dataset.department = department
            db.session.add(dataset)
            db.session.commit()
            save_document(app, dataset)
            audit("Загрузка набора данных", "Dataset", dataset.name)
            flash("Набор зарегистрирован и добавлен в каталог.", "success")
            return redirect(url_for("datasets"))
        return render_template("dataset_form.html", dataset=None, categories=DATA_CATEGORIES, departments=DATA_DEPARTMENTS, department_by_category=CATEGORY_DEPARTMENTS)

    @app.route("/datasets/<int:dataset_id>/edit", methods=["GET", "POST"])
    @roles("owner", "steward", "admin")
    def dataset_edit(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        user = current_user()
        if dataset.status in ("archive", "missing", "deleted"):
            flash("Архивные и отсутствующие файлы нельзя редактировать.", "error")
            return redirect(url_for("archive") if dataset.status == "archive" else url_for("datasets"))
        if user.role == "owner" and dataset.owner_id != user.id:
            flash("Владелец может изменять только собственные наборы данных.", "error")
            return redirect(url_for("datasets"))
        if user.role == "admin" and dataset.owner != "Демонстрационные данные":
            flash("Администратор может изменять метаданные только демонстрационных файлов.", "error")
            return redirect(url_for("datasets"))
        if request.method == "POST":
            name = request.form.get("name", dataset.name).strip()
            category = request.form.get("category", dataset.category)
            department = request.form.get("department", dataset.department)
            description = request.form.get("description", "").strip()
            if (
                not name
                or len(name) > 160
                or category not in DATA_CATEGORIES
                or department not in DATA_DEPARTMENTS
            ):
                flash("Проверьте название, категорию и подразделение.", "error")
                return render_template("dataset_form.html", dataset=dataset, categories=DATA_CATEGORIES, departments=DATA_DEPARTMENTS, department_by_category=CATEGORY_DEPARTMENTS)
            storage_rule = StorageRule.query.filter_by(category=category).first()
            retention_days = storage_rule.retention_days if storage_rule else 365
            changed = (
                dataset.name != name
                or dataset.description != description
                or dataset.category != category
                or dataset.department != department
                or dataset.retention_days != retention_days
            )
            dataset.name = name
            dataset.category = category
            dataset.department = department
            dataset.description = description
            dataset.retention_days = retention_days
            if changed:
                dataset.updated_at = utc_now()
            db.session.commit()
            if changed:
                save_document(app, dataset)
                audit("Изменение метаданных набора", "Dataset", dataset.name)
            flash("Изменения сохранены.", "success")
            return redirect(url_for("datasets"))
        return render_template(
            "dataset_form.html",
            dataset=dataset,
            categories=DATA_CATEGORIES,
            departments=DATA_DEPARTMENTS,
            department_by_category=CATEGORY_DEPARTMENTS,
            can_edit_metadata=True,
        )

    @app.get("/datasets/<int:dataset_id>/view")
    @login_required
    def dataset_view(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        return send_dataset_file(dataset, as_attachment=False)

    @app.get("/datasets/<int:dataset_id>/download")
    @login_required
    def dataset_download(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        return send_dataset_file(dataset, as_attachment=True)

    @app.post("/datasets/<int:dataset_id>/delete")
    @roles("owner")
    def dataset_delete(dataset_id):
        dataset = get_entity_or_404(Dataset, dataset_id)
        user = current_user()
        if dataset.status != "active":
            flash("Запрос на удаление можно направить только для активного файла.", "error")
            return redirect(url_for("datasets"))
        if dataset.owner_id != user.id:
            flash("Запрос удаления можно направить только для собственного набора.", "error")
            return redirect(url_for("datasets"))
        existing = LifecycleRequest.query.filter_by(dataset_id=dataset.id, action="deleted", status="pending").first()
        if not existing:
            db.session.add(LifecycleRequest(dataset_id=dataset.id, requested_by=user.email, action="deleted"))
            db.session.commit()
        audit("Запрос на удаление", "Dataset", dataset.name)
        flash("Запрос на удаление направлен администратору хранилища.", "success")
        return redirect(url_for("datasets"))

    @app.route("/lifecycle", methods=["GET", "POST"])
    @roles("owner", "steward", "admin")
    def lifecycle():
        sync_demo_files(app)
        reconcile_managed_files(app)
        apply_retention_policies(app)
        if request.method == "POST":
            user = current_user()
            selected_id = request.form.get("dataset_id", "").strip()
            selected = get_entity_or_404(Dataset, int(selected_id)) if selected_id.isdigit() else None
            action = request.form.get("action")
            if user.role == "owner":
                if selected is None:
                    abort(400)
                if selected.owner_id != user.id:
                    flash("Можно запрашивать операции только со своими наборами.", "error")
                elif selected.status not in ("active", "archive"):
                    flash("Запрос возможен только для существующего файла.", "error")
                elif action == "archive" and selected.status == "archive":
                    flash("Файл уже находится в архиве.", "error")
                elif action in ("archive", "deleted"):
                    existing = LifecycleRequest.query.filter_by(dataset_id=selected.id, action=action, status="pending").first()
                    if not existing:
                        db.session.add(LifecycleRequest(dataset_id=selected.id, requested_by=user.email, action=action))
                        db.session.commit()
                    audit("Запрос жизненного цикла", "Dataset", f"{selected.name}: {action}")
                    flash("Запрос направлен администратору.", "success")
            elif user.role == "steward":
                if action == "save_rule":
                    category = request.form.get("category", "").strip()
                    try:
                        retention_years = int(request.form.get("retention_years", "1"))
                    except ValueError:
                        retention_years = 0
                    expiry_action = request.form.get("expiry_action", "")
                    if (
                        category not in DATA_CATEGORIES
                        or not 1 <= retention_years <= 100
                        or expiry_action not in ("archive", "deleted")
                    ):
                        flash("Укажите категорию, срок от 1 до 100 лет и действие по истечении срока.", "error")
                        return redirect(url_for("lifecycle"))
                    rule = StorageRule.query.filter_by(category=category).first()
                    if rule:
                        rule.retention_days = retention_years * 365
                        rule.expiry_action = expiry_action
                        rule.updated_by = user.email
                        rule.updated_at = utc_now()
                    else:
                        db.session.add(StorageRule(
                            category=category,
                            retention_days=retention_years * 365,
                            expiry_action=expiry_action,
                            updated_by=user.email,
                        ))
                    db.session.commit()
                    apply_retention_policies(app)
                    audit("Настройка правила хранения", "StorageRule", category)
                    flash("Правило хранения сохранено.", "success")
                elif selected is None:
                    abort(400)
                elif action == "duplicate":
                    possible_duplicates = redundancy_candidates(
                        Dataset.query.filter(Dataset.status.in_(("active", "archive"))).all()
                    )
                    candidate = next((
                        item for item in possible_duplicates
                        if item["dataset_id"] == selected.id
                        and item["candidate_type"] == "Полный дубликат"
                    ), None)
                    if selected.status != "active" or candidate is None:
                        flash("Подтвердить можно только актуальный активный дубликат.", "error")
                    else:
                        selected.duplicate_group = selected.checksum
                        db.session.commit()
                        save_document(app, selected)
                        audit("Подтверждение дубликата", "Dataset", selected.name)
                        flash("Дубликат подтверждён.", "success")
            elif user.role == "admin":
                if selected is None:
                    abort(400)
                if action in ("archive_candidate", "delete_candidate"):
                    global_candidates = redundancy_candidates(
                        Dataset.query.filter(Dataset.status.in_(("active", "archive"))).all()
                    )
                    candidate_ids = {item["dataset_id"] for item in global_candidates}
                    if selected.id not in candidate_ids:
                        flash("Кандидат устарел или отсутствует в текущем списке.", "error")
                    elif action == "archive_candidate" and selected.status != "active":
                        flash("Архивировать можно только активный файл.", "error")
                    else:
                        if action == "archive_candidate":
                            selected.status = "archive"
                            selected.previous_status = None
                            operation = "архивирован"
                        else:
                            delete_managed_dataset(selected)
                            operation = "удалён"
                        if action == "archive_candidate":
                            db.session.commit()
                            save_document(app, selected)
                        audit("Операция по кандидату", "Dataset", f"{selected.name}: {selected.status}")
                        flash(f"Файл {operation}.", "success")
                else:
                    request_id = int(request.form.get("request_id", 0) or 0)
                    lifecycle_request = db.session.get(LifecycleRequest, request_id)
                    if (
                        lifecycle_request
                        and lifecycle_request.dataset_id == selected.id
                        and lifecycle_request.status == "pending"
                    ):
                        lifecycle_request.status = "approved" if action == "approve" else "rejected"
                        lifecycle_request.reviewed_by = user.email
                        lifecycle_request.updated_at = utc_now()
                        if lifecycle_request.status == "approved":
                            if lifecycle_request.action == "deleted" and selected.status != "missing":
                                managed_file_path(selected).unlink()
                            selected.status = lifecycle_request.action
                            selected.previous_status = None
                            db.session.commit()
                            save_document(app, selected)
                            audit("Исполнение подтверждённой операции", "Dataset", f"{selected.name}: {selected.status}")
                            flash("Подтверждённая операция выполнена.", "success")
                        else:
                            db.session.commit()
                            audit("Отклонение запроса жизненного цикла", "Dataset", selected.name)
                            flash("Запрос отклонён.", "success")
        datasets_query = Dataset.query.filter(
            Dataset.managed_path.isnot(None),
            Dataset.status == "active",
        )
        if current_user().role == "owner":
            datasets_query = datasets_query.filter(
                Dataset.owner_id == current_user().id,
            )
        datasets = datasets_query.all()
        requests = LifecycleRequest.query.order_by(LifecycleRequest.created_at.desc()).all()
        stored_rules = {
            rule.category: rule for rule in StorageRule.query.all()
        }
        rules = [
            {
                "category": category,
                "retention_days": stored_rules[category].retention_days if category in stored_rules else 365,
                "expiry_action": stored_rules[category].expiry_action if category in stored_rules else "archive",
            }
            for category in DATA_CATEGORIES
        ]
        candidates_scope = [
            item for item in Dataset.query.filter(Dataset.status.in_(("active", "archive"))).all()
            if current_user().role != "owner" or item.owner_id == current_user().id
        ]
        candidates = redundancy_candidates(candidates_scope)
        return render_template(
            "lifecycle.html",
            datasets=datasets,
            lifecycle_requests=requests,
            rules=rules,
            redundancy_candidates=candidates,
            categories=DATA_CATEGORIES,
        )

    @app.route("/backup", methods=["GET", "POST"])
    @roles("admin")
    def backup():
        filename = None
        backup_result = None
        operation_succeeded = False
        sync_demo_files(app)
        reconcile_managed_files(app)
        if request.method == "POST":
            action = request.form.get("action")
            if action == "verify":
                filename = request.form.get("filename", "")
                try:
                    backup_result = verify_backup(app, filename)
                    operation_succeeded = True
                    audit("Проверка целостности резервной копии", "Backup", filename)
                    flash(
                        f"Копия {filename} проверена: {backup_result['datasets']} наборов, "
                        f"{backup_result['files']} файлов.",
                        "success",
                    )
                except (FileNotFoundError, ValueError) as error:
                    flash(f"Не удалось проверить резервную копию: {error}", "error")
            elif action == "restore":
                filename = request.form.get("filename", "")
                try:
                    restored = restore_backup(app, filename)
                    operation_succeeded = True
                    audit("Восстановление из резервной копии", "Backup", filename)
                    backup_result = {"datasets": len(restored), "files": None}
                    flash(f"Из копии {filename} восстановлено наборов: {len(restored)}.", "success")
                except (FileNotFoundError, ValueError) as error:
                    flash(f"Не удалось восстановить резервную копию: {error}", "error")
            else:
                backup_type = "incremental" if action == "incremental" else "full"
                try:
                    filename = make_backup(app, Dataset.query.all(), backup_type)
                    operation_succeeded = True
                    audit(f"Создание {'инкрементальной' if backup_type == 'incremental' else 'полной'} резервной копии", "Backup", filename)
                    flash(f"Резервная копия создана: {filename}", "success")
                except ValueError as error:
                    flash(f"Не удалось создать резервную копию: {error}", "error")
        backups = []
        for path in sorted(
            Path(app.config["BACKUP_DIR"]).glob("backup_*.zip"),
            key=lambda item: item.name,
            reverse=True,
        ):
            checksum = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    checksum.update(chunk)
            backups.append({
                "name": path.name,
                "created_at": format_local_time(
                    datetime.strptime(path.name[7:22], "%Y%m%d_%H%M%S")
                ),
                "type": "Полное" if path.name.endswith("_full.zip") else "Инкрементальное",
                "size_mb": round(path.stat().st_size / (1024 * 1024), 3),
                "sha256": checksum.hexdigest(),
            })
        return render_template(
            "backup.html",
            filename=filename,
            backups=backups,
            backup_result=backup_result,
            operation_succeeded=operation_succeeded,
        )

    @app.route("/audit")
    @roles("auditor")
    def audit_page():
        return render_template("audit.html", logs=AuditLog.query.order_by(AuditLog.created_at.desc()).limit(100).all())

    @app.route("/dashboard/export")
    @roles("auditor")
    def dashboard_export():
        sync_demo_files(app)
        reconcile_managed_files(app)
        apply_retention_policies(app)
        datasets = Dataset.query.filter(
            Dataset.managed_path.isnot(None),
            Dataset.status.in_(("active", "archive")),
        ).all()
        metrics = calculate_metrics(datasets)
        distributions = volume_distributions(datasets)
        settings = db.session.get(StorageMetricSetting, 1)
        cost = calculate_cost(
            datasets,
            settings.price_per_gb_month,
            settings.kwh_per_gb_month,
        )
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Раздел", "Показатель", "Значение", "Единица"])
        writer.writerow(["Отчёт экологичности данных", "Сформирован", format_local_time(utc_now()), "UTC+3"])
        writer.writerow(["Отчёт экологичности данных", "Наборов данных", len(datasets), "шт."])
        metric_labels = {
            "index": ("Интегральный индекс экологичности", "балл из 100"),
            "total_mb": ("Общий объём", "МБ"),
            "volume": ("Объёмная токсичность", "%"),
            "redundancy": ("Избыточность", "%"),
            "freshness": ("Неактуальность", "%"),
            "quality": ("Качество данных", "%"),
            "inactive_pct": ("Без обращений более порога", "%"),
            "expired_pct": ("Истёк срок хранения", "%"),
            "missing_fields_pct": ("Пустые CSV-ячейки", "%"),
            "verification_fail_pct": ("Ошибки верификации", "%"),
            "anomaly_pct": ("Аномальные CSV-ячейки", "%"),
            "duplicate_count": ("Записи в группах дубликатов", "шт."),
            "extra_duplicate_count": ("Лишние копии", "шт."),
            "anomaly_cells": ("Аномальные ячейки CSV", "шт."),
            "empty_cells": ("Пустые CSV-ячейки", "шт."),
            "total_cells": ("Распознанные CSV-ячейки", "шт."),
            "compression_saving_kb": ("Потенциальная экономия от сжатия", "КБ"),
        }
        for key, (label, unit) in metric_labels.items():
            writer.writerow(["Экологические метрики", label, metrics[key], unit])
        writer.writerow(["Экологические метрики", "Стоимость хранения в месяц", cost["monthly_cost"], "₽"])
        writer.writerow(["Экологические метрики", "Энергопотребление хранения в месяц", cost["monthly_energy"], "кВт·ч"])
        writer.writerow(["Экологические метрики", "Потенциально высвобождаемый объём", cost["potential_saving_mb"], "МБ"])
        writer.writerow(["Экологические метрики", "Стоимость дубликатов", cost["duplicate_cost"], "₽/мес."])
        writer.writerow(["Экологические метрики", "Стоимость тёмных данных", cost["stale_cost"], "₽/мес."])
        writer.writerow(["Экологические метрики", "Энергия дубликатов", cost["duplicate_energy"], "кВт·ч/мес."])
        writer.writerow(["Экологические метрики", "Энергия тёмных данных", cost["stale_energy"], "кВт·ч/мес."])
        writer.writerow(["Методика расчёта", "Источник тарифа хранения", settings.price_source, ""])
        writer.writerow(["Методика расчёта", "Источник показателя энергопотребления", settings.energy_source, ""])
        history = (
            MetricSnapshot.query
            .filter_by(scope_user_id=None)
            .order_by(MetricSnapshot.created_at.desc())
            .limit(12)
            .all()
        )
        history_labels = {
            "index": "Интегральный индекс экологичности",
            "volume": "Объёмная токсичность",
            "redundancy": "Избыточность",
            "freshness": "Неактуальность",
            "quality": "Качество данных",
        }
        for snapshot in reversed(history):
            snapshot_metrics = json.loads(snapshot.metrics_json)
            for key, label in history_labels.items():
                writer.writerow([
                    f"История метрик {format_local_time(snapshot.created_at)}",
                    label,
                    snapshot_metrics[key],
                    "балл из 100" if key == "index" else "%",
                ])
        for group_name, key in (
            ("Объём по категориям", "categories"),
            ("Объём по типам файлов", "types"),
            ("Объём по подразделениям", "departments"),
        ):
            for item in distributions[key]:
                label = item.get("category") or item.get("name")
                writer.writerow([group_name, label, item["size_mb"], "МБ"])
        recommendations = metrics["recommendations"] or ["Критичных рекомендаций нет."]
        for recommendation in recommendations:
            writer.writerow(["Практические рекомендации", recommendation, "", ""])
        audit("Экспорт отчёта экологичности данных", "Dashboard", f"наборов: {len(datasets)}")
        return Response(
            output.getvalue().encode("utf-8-sig"),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=datacycle_ecology_report.csv"},
        )

    @app.route("/admin/storage-metrics", methods=["GET", "POST"])
    @roles("admin")
    def admin_storage_metrics():
        setting = db.session.get(StorageMetricSetting, 1)
        if request.method == "POST":
            try:
                price_per_gb_month = float(request.form.get("price_per_gb_month", ""))
                kwh_per_gb_month = float(request.form.get("kwh_per_gb_month", ""))
            except ValueError:
                price_per_gb_month = kwh_per_gb_month = -1
            price_source = request.form.get("price_source", "").strip()
            energy_source = request.form.get("energy_source", "").strip()
            if (
                not math.isfinite(price_per_gb_month)
                or not math.isfinite(kwh_per_gb_month)
                or price_per_gb_month < 0
                or kwh_per_gb_month < 0
                or not price_source
                or not energy_source
                or len(price_source) > 250
                or len(energy_source) > 250
            ):
                flash("Введите неотрицательные удельные показатели и укажите их источники.", "error")
            else:
                setting.price_per_gb_month = price_per_gb_month
                setting.kwh_per_gb_month = kwh_per_gb_month
                setting.price_source = price_source
                setting.energy_source = energy_source
                setting.updated_by = current_user().email
                setting.updated_at = utc_now()
                db.session.commit()
                audit("Изменение удельных показателей хранения", "StorageMetricSetting")
                flash("Показатели стоимости и энергопотребления обновлены.", "success")
                return redirect(url_for("admin_storage_metrics"))
        return render_template("admin_storage_metrics.html", setting=setting)

    @app.route("/admin/users", methods=["GET", "POST"])
    @roles("admin")
    def admin_users():
        if request.method == "POST":
            action = request.form.get("action")
            valid_roles = ("owner", "steward", "admin", "auditor")

            if action == "create_user":
                full_name = request.form.get("full_name", "").strip()
                email = request.form.get("email", "").strip().lower()
                temporary_password = request.form.get("temporary_password", "")
                role = request.form.get("role", "")
                if not full_name or not email or "@" not in email or any(char.isspace() for char in email):
                    flash("Укажите имя и корректный адрес электронной почты.", "error")
                elif len(temporary_password) < 8:
                    flash("Временный пароль должен содержать не менее 8 символов.", "error")
                elif role not in valid_roles:
                    flash("Выберите допустимую роль нового пользователя.", "error")
                elif User.query.filter_by(email=email).first():
                    flash("Пользователь с таким адресом уже зарегистрирован.", "error")
                else:
                    user = User(
                        full_name=full_name,
                        email=email,
                        password_hash=generate_password_hash(temporary_password),
                        role=role,
                    )
                    db.session.add(user)
                    db.session.commit()
                    audit("Создание пользователя", "User", f"{email}: роль {role}")
                    flash("Пользователь создан. Передайте ему адрес и временный пароль.", "success")
            elif action == "change_role":
                user = db.session.get(User, int(request.form["user_id"]))
                if user is None:
                    abort(404)
                new_role = request.form.get("role", "")
                if user.email == "admin@insure.local" and new_role != "admin":
                    flash("Роль главного администратора изменить нельзя.", "error")
                elif new_role not in valid_roles:
                    flash("Выберите допустимую роль.", "error")
                else:
                    old_role = user.role
                    user.role = new_role
                    db.session.commit()
                    audit("Изменение роли пользователя", "User", f"{user.email}: {old_role}->{new_role}")
                    flash("Роль пользователя изменена.", "success")
        return render_template("admin_users.html", users=User.query.order_by(User.full_name).all())

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        user = current_user()
        if request.method == "POST":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")
            if not check_password_hash(user.password_hash, current_password):
                flash("Текущий пароль введён неверно.", "error")
            elif len(new_password) < 8:
                flash("Новый пароль должен содержать не менее 8 символов.", "error")
            elif new_password != confirm_password:
                flash("Новый пароль и подтверждение не совпадают.", "error")
            else:
                user.password_hash = generate_password_hash(new_password)
                db.session.commit()
                audit("Изменение собственного пароля", "User", user.email)
                flash("Пароль успешно изменён.", "success")
                return redirect(url_for("profile"))
        return render_template("profile.html", user=user)

    @app.route("/author")
    @login_required
    def author():
        return render_template("author.html")