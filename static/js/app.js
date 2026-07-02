document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('textarea').forEach(area => {
    area.addEventListener('input', () => {
      area.style.height = 'auto';
      area.style.height = `${area.scrollHeight}px`;
    });
  });
});
