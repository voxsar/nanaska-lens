document.addEventListener('click', async event => {
  const button = event.target.closest('[data-copy]');
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    const old = button.textContent; button.textContent = '✓';
    setTimeout(() => { button.textContent = old; }, 1300);
  } catch { window.prompt('Copy this link:', button.dataset.copy); }
});
document.querySelectorAll('form[data-confirm]').forEach(form => form.addEventListener('submit', event => {
  if (!window.confirm(form.dataset.confirm)) event.preventDefault();
}));
const search = document.querySelector('#link-search');
if (search) search.addEventListener('input', () => {
  document.querySelectorAll('#links-table tr').forEach(row => { row.hidden = !row.dataset.search.includes(search.value.toLowerCase()); });
});
