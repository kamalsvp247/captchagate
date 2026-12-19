/*
 * CaptchaGate embeddable widget.
 * Usage:
 *   <script src="https://captchagate.fly.dev/widget.js" defer></script>
 *   <div class="captchagate" data-sitekey="cg_site_..."></div>
 *   <input type="hidden" name="captchagate-token"> is added automatically.
 */
(function () {
  'use strict';

  var current = document.currentScript;
  var scriptSrc = current ? current.src : '';
  if (!scriptSrc) {
    var scripts = document.getElementsByTagName('script');
    scriptSrc = scripts[scripts.length - 1] ? scripts[scripts.length - 1].src : '';
  }
  var widgetOrigin;
  try {
    widgetOrigin = new URL(scriptSrc).origin;
  } catch (err) {
    widgetOrigin = '';
  }
  if (!widgetOrigin) return;

  function render(container) {
    if (!container || container.dataset.cgRendered === '1') return;
    var siteKey = container.getAttribute('data-sitekey') || container.getAttribute('data-captchagate-sitekey');
    if (!siteKey) return;
    container.dataset.cgRendered = '1';

    var iframe = document.createElement('iframe');
    iframe.src = widgetOrigin + '/widget/frame?site_key=' + encodeURIComponent(siteKey) + '&origin=' + encodeURIComponent(window.location.origin);
    iframe.title = 'CaptchaGate human verification';
    iframe.width = '100%';
    iframe.height = '84';
    iframe.style.border = '0';
    iframe.style.display = 'block';
    iframe.setAttribute('scrolling', 'no');
    container.appendChild(iframe);

    var input = document.createElement('input');
    input.type = 'hidden';
    input.name = container.getAttribute('data-input-name') || 'captchagate-token';
    container.appendChild(input);

    window.addEventListener('message', function (event) {
      if (event.origin !== widgetOrigin) return;
      var data = event.data;
      if (!data || data.source !== 'captchagate' || data.type !== 'verified' || typeof data.token !== 'string') return;
      input.value = data.token;
      container.dataset.cgVerified = '1';
      container.dispatchEvent(new CustomEvent('captchagate:verified', {
        detail: { token: data.token, expiresAt: data.expiresAt },
        bubbles: true
      }));
    });
  }

  function scan(root) {
    var scope = root && root.querySelectorAll ? root : document;
    var nodes = scope.querySelectorAll('[data-sitekey].captchagate, .captchagate[data-sitekey], [data-captchagate-sitekey]');
    for (var i = 0; i < nodes.length; i += 1) render(nodes[i]);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { scan(document); });
  } else {
    scan(document);
  }

  window.CaptchaGate = { render: render, scan: scan, origin: widgetOrigin };
})();
