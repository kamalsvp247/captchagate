(function () {
  'use strict';

  // Landing page: react to the live demo completing.
  var frame = document.getElementById('demo-widget');
  if (!frame) return;

  window.addEventListener('message', function (event) {
    if (event.source !== frame.contentWindow) return;
    var data = event.data;
    if (!data || data.source !== 'captchagate' || data.type !== 'demo-verified') return;
    frame.style.height = '104px';
    frame.setAttribute('title', 'CaptchaGate live demo — verified');
  });

  // Keep the nav toggle state in sync with its aria-expanded attribute.
  var toggle = document.querySelector('.nav-toggle');
  var links = document.getElementById('nav-links');
  if (toggle && links) {
    toggle.addEventListener('click', function () {
      var open = links.classList.contains('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }
})();
