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
        const shown = section.dataset.sourceSection.split(' ').includes(kind.value);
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
  document.addEventListener('DOMContentLoaded', () => {
    const wizard = document.querySelector('[data-config-wizard]');
    if (!wizard) return;
    const steps = wizard.querySelectorAll('[data-wizard-step]');
    function showStep(num) {
      steps.forEach(s => { s.hidden = s.dataset.wizardStep !== String(num); });
      wizard.querySelectorAll('[data-wizard-nav]').forEach(btn => {
        btn.classList.toggle('primary', btn.dataset.wizardNav === String(num));
        btn.classList.toggle('secondary', btn.dataset.wizardNav !== String(num));
      });
    }
    wizard.addEventListener('click', e => {
      const nav = e.target.closest('[data-wizard-nav]');
      if (nav) { showStep(nav.dataset.wizardNav); return; }
      const add = e.target.closest('[data-cf-add]');
      if (add) {
        const id = add.dataset.cfAdd;
        const tpl = wizard.querySelector(`template[data-cf-template="${id}"]`);
        const list = wizard.querySelector(`[data-cf-list="${id}"]`);
        if (!tpl || !list) return;
        const idx = Date.now() + Math.floor(Math.random() * 1000);
        const frag = tpl.content.cloneNode(true);
        frag.querySelectorAll('input').forEach(inp => {
          if (inp.value === '__ROW__') inp.value = String(idx);
          inp.name = inp.name.replace('__ROW__', String(idx));
        });
        list.appendChild(frag);
        return;
      }
      const rem = e.target.closest('[data-cf-remove]');
      if (rem) { rem.closest('[data-cf-item]')?.remove(); }
    });
    showStep(1);
  });
  document.addEventListener('DOMContentLoaded', () => {
    const installForm = document.querySelector('[data-install-form]');
    if (!installForm) return;
    const btn = installForm.querySelector('[data-install-btn]');
    const wrap = installForm.querySelector('[data-install-progress]');
    const fill = installForm.querySelector('[data-install-fill]');
    const step = installForm.querySelector('[data-install-step]');
    const statusUrl = installForm.dataset.installStatus;
    function pollInstall() {
      const timer = setInterval(async () => {
        try {
          const sr = await fetch(statusUrl, { headers: { 'Accept': 'application/json' } });
          if (!sr.ok) return;
          const st = await sr.json();
          fill.style.width = `${st.percent || 10}%`;
          step.textContent = st.step || 'Installing...';
          if (st.done) {
            clearInterval(timer);
            window.location.reload();
          } else if (st.error) {
            clearInterval(timer);
            step.textContent = st.error;
            btn.disabled = false;
            btn.textContent = 'Install package';
          }
        } catch (_) {}
      }, 400);
    }
    if (installForm.dataset.installActive === 'true') {
      pollInstall();
    }
    installForm.addEventListener('submit', async e => {
      e.preventDefault();
      btn.disabled = true;
      btn.textContent = 'Installing...';
      wrap.hidden = false;
      fill.style.width = '5%';
      step.textContent = 'Starting installation...';
      try {
        const res = await fetch(installForm.action, {
          method: 'POST',
          headers: { 'Accept': 'application/json' },
          body: new URLSearchParams(new FormData(installForm))
        });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(data.error || 'Installation could not start.');
        }
        pollInstall();
      } catch (err) {
        step.textContent = err.message;
        btn.disabled = false;
        btn.textContent = 'Install package';
      }
    });
  });
  document.addEventListener('DOMContentLoaded', () => {
    const dialog = document.querySelector('[data-schema-dialog]');
    if (!dialog) return;
    const title = dialog.querySelector('[data-schema-title]');
    const body = dialog.querySelector('[data-schema-body]');
    document.addEventListener('click', e => {
      const open = e.target.closest('[data-schema-open]');
      if (open) {
        const name = open.dataset.schemaOpen;
        const tpl = document.querySelector(`template[data-schema-content="${name}"]`);
        if (!tpl) return;
        title.textContent = `${name} · Input schema`;
        body.textContent = tpl.content.textContent || tpl.innerHTML;
        dialog.showModal();
        return;
      }
      if (e.target.closest('[data-schema-close]') || e.target === dialog) {
        dialog.close();
      }
    });
  });
})();
