(function () {
  'use strict';

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        fallbackCopy(text);
      });
    }
    fallbackCopy(text);
    return Promise.resolve();
  }

  function fallbackCopy(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
    } catch (err) {
      /* ignore */
    }
    document.body.removeChild(area);
  }

  document.addEventListener('click', function (event) {
    var toggle = event.target.closest('.nav-toggle');
    if (toggle) {
      var links = document.getElementById('nav-links');
      if (links) links.classList.toggle('open');
      return;
    }

    var copyBtn = event.target.closest('[data-copy-target]');
    if (copyBtn) {
      var target = document.querySelector(copyBtn.getAttribute('data-copy-target'));
      if (!target) return;
      copyText(target.innerText || target.textContent || '').then(function () {
        var original = copyBtn.textContent;
        copyBtn.textContent = 'Copied';
        setTimeout(function () {
          copyBtn.textContent = original;
        }, 1200);
      });
      return;
    }

    var docsLink = event.target.closest('.docs-nav a');
    if (docsLink) {
      var linksAll = document.querySelectorAll('.docs-nav a');
      for (var i = 0; i < linksAll.length; i += 1) linksAll[i].classList.remove('active');
      docsLink.classList.add('active');
    }
  });

  // Basic scroll spy for the docs sidebar.
  var headings = document.querySelectorAll('.docs-content h2[id]');
  if (headings.length) {
    var spy = function () {
      var current = null;
      for (var i = 0; i < headings.length; i += 1) {
        if (headings[i].getBoundingClientRect().top <= 120) current = headings[i];
      }
      if (!current) return;
      var navLinks = document.querySelectorAll('.docs-nav a');
      for (var j = 0; j < navLinks.length; j += 1) {
        navLinks[j].classList.toggle('active', navLinks[j].getAttribute('href') === '#' + current.id);
      }
    };
    window.addEventListener('scroll', spy, { passive: true });
    spy();
  }
})();
