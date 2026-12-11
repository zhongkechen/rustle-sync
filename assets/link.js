'use strict';
const fragment = window.location.hash;
if (fragment.length > 1 && window.location.href.length <= 8192) {
  const fields = new URLSearchParams(fragment.slice(1));
  const kind = fields.get('r');
  const instructions = document.getElementById('instructions');
  const copy = document.getElementById('copy');
  const openClient = document.getElementById('open-client');
  if (kind === 'folder') {
    instructions.textContent = 'In the receiving Rustle Sync Web UI, choose Add folder, then Join, and paste this link.';
  } else if (kind === 'job') {
    instructions.textContent = 'In the receiving Rustle Sync Web UI, choose Receive files and paste this link.';
  } else {
    instructions.textContent = 'Open this link in the installed Sync client, or copy it into the client manually.';
    openClient.href = 'btsync://' + window.location.host + window.location.pathname + fragment;
    openClient.hidden = false;
  }
  copy.hidden = false;
  copy.addEventListener('click', async () => {
    const status = document.getElementById('copy-status');
    try {
      await navigator.clipboard.writeText(window.location.href);
      status.textContent = 'Link copied.';
    } catch (_) {
      status.textContent = 'Copy the complete address from your browser address bar.';
    }
  });
}
