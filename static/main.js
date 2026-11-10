'use strict';
document.addEventListener('DOMContentLoaded', () => {
  const workspace = document.getElementById('workspace');
  const choices = [...document.querySelectorAll('input[name="profile"]')];
  const config = [...document.querySelectorAll('[data-profile-config]')];
  const normalText = document.getElementById('normal-text');
  function updateProfile(profile) {
    const radio = choices.find(item => item.value === profile);
    if (radio) radio.checked = true;
    config.forEach(section => { section.hidden = section.dataset.profileConfig !== profile; });
    if (normalText) normalText.required = profile === 'normal';
  }
  choices.forEach(item => item.addEventListener('change', () => updateProfile(item.value)));
  updateProfile(choices.find(item => item.checked)?.value || 'pro');

  function openWorkspace() { if (workspace) workspace.open = true; }
  document.querySelectorAll('[data-open-workspace]').forEach(link => {
    link.addEventListener('click', () => {
      const profile = link.dataset.setProfile;
      if (profile) updateProfile(profile);
      openWorkspace();
    });
  });
  if (['#workspace','#scan','#connect','#channel-queue','#results','#settings','#privacy-controls'].includes(window.location.hash)) {
    openWorkspace();
  }
  window.addEventListener('hashchange', () => {
    if (['#workspace','#scan','#connect','#channel-queue','#results','#settings','#privacy-controls'].includes(window.location.hash)) openWorkspace();
  });

  const scanForm = document.getElementById('scan-form');
  const video = document.getElementById('video');
  if (scanForm && video) {
    document.querySelector('[data-scan-single]')?.addEventListener('click', () => { video.required = true; });
    document.querySelector('[data-scan-channel]')?.addEventListener('click', () => { video.required = false; });
  }
  const filters = [...document.querySelectorAll('[data-filter]')];
  filters.forEach(button => button.addEventListener('click', () => {
    filters.forEach(other => other.classList.toggle('selected', other === button));
    document.querySelectorAll('tr[data-status]').forEach(row => {
      row.hidden = button.dataset.filter !== 'all' && row.dataset.status !== button.dataset.filter;
    });
  }));
  function attachHoldConfirmation(formId, inputId) {
    const form = document.getElementById(formId);
    if (!form) return;
    form.addEventListener('submit', event => {
      const submitter = event.submitter;
      // Trust-this-author buttons post to a different form. Never intercept those.
      if (submitter?.getAttribute('form') === 'trust-author-form') return;
      const ids = form.querySelectorAll('input[name="ids"]:checked');
      const confirmation = document.getElementById(inputId)?.value.trim();
      if (!ids.length || ids.length > 50 || confirmation !== 'HOLD') {
        event.preventDefault();
        alert('Select 1–50 flagged comments and type HOLD exactly.');
      } else if (!window.confirm(`Hold ${ids.length} selected comments for review on YouTube?`)) {
        event.preventDefault();
      }
    });
  }
  attachHoldConfirmation('moderation-form', 'confirm');
  attachHoldConfirmation('channel-hold-form', 'queue-confirm');

  // The browser can advance only within the explicitly claimed four-video batch.
  // Server-side review gate prevents moving to a new batch automatically.
  const currentBatchStep = document.getElementById('scan-one-auto');
  if (currentBatchStep && !document.getElementById('workspace')?.dataset.manualPause) {
    window.setTimeout(() => currentBatchStep.requestSubmit(), 450);
  }
});
