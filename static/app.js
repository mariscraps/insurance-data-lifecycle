// Небольшие клиентские улучшения интерфейса без переноса бизнес-логики из Python.
document.querySelectorAll('.flash').forEach((message) => {
  window.setTimeout(() => message.remove(), 5000);
});