(() => {
  'use strict';
  const validThemes = ['light', 'dark', 'system'];
  const media = window.matchMedia('(prefers-color-scheme: dark)');
  let preference = 'system';
  try { const saved = localStorage.getItem('node804.theme'); if (validThemes.includes(saved)) preference = saved; } catch (_) {}
  function applyTheme() {
    document.documentElement.dataset.theme = preference === 'system' ? (media.matches ? 'dark' : 'light') : preference;
    document.querySelectorAll('[data-theme-select]').forEach(select => { select.value = preference; });
  }
  applyTheme();
  media.addEventListener('change', applyTheme);
  document.addEventListener('DOMContentLoaded', () => {
    applyTheme();
    document.querySelectorAll('[data-theme-select]').forEach(select => select.addEventListener('change', () => {
      if (!validThemes.includes(select.value)) return;
      preference = select.value;
      try { localStorage.setItem('node804.theme', preference); } catch (_) {}
      applyTheme();
    }));
    const form = document.querySelector('[data-registration-form]');
    if (!form) return;
    const kind = form.querySelector('[data-source-select]');
    const preset = form.querySelector('[data-catalog-select]');
    function sections() {
      form.querySelectorAll('[data-source-section]').forEach(section => {
        const fixedArgs = kind.value === 'local' && !!form.elements.local_profile.value;
        const shown = section.dataset.sourceSection.split(' ').includes(kind.value) && !(fixedArgs && section.classList.contains('advanced'));
        section.hidden = !shown;
        section.querySelectorAll('input,select,textarea').forEach(input => {
          input.disabled = !shown;
          input.required = shown && (input.dataset.requiredFor || '').split(' ').includes(kind.value);
        });
      });
    }
    function populatePreset(force) {
      const option = preset.selectedOptions[0];
      if (!option || kind.value !== 'catalog') return;
      for (const [name, value] of [['name', option.dataset.name], ['id', option.dataset.serverId], ['source_version', option.dataset.version]]) {
        const input = form.elements.namedItem(name);
        if (force || !input.value) input.value = value;
      }
    }
    form.elements.local_profile.addEventListener('change', sections);
    let previous = kind.value;
    kind.addEventListener('change', () => {
      if (previous === 'catalog' && kind.value !== 'catalog') {
        form.elements.namedItem('source_version').value = '';
        const option = preset.selectedOptions[0];
        if (form.elements.namedItem('name').value === option.dataset.name) form.elements.namedItem('name').value = '';
        if (form.elements.namedItem('id').value === option.dataset.serverId) form.elements.namedItem('id').value = '';
      }
      sections(); populatePreset(false); previous = kind.value;
    });
    preset.addEventListener('change', () => populatePreset(true));
    sections(); populatePreset(false);
  });
})();
