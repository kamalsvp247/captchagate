(function () {
  'use strict';

  var params = new URLSearchParams(window.location.search);
  var demo = params.get('demo') === '1';
  var siteKey = params.get('site_key') || '';
  var queryOrigin = params.get('origin') || '';

  var widget = document.getElementById('cg-widget');
  var label = document.getElementById('cg-label');
  var detail = document.getElementById('cg-detail');

  var busy = false;
  var verified = false;

  function normalizeOrigin(value) {
    try {
      var url = new URL(value);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
      return url.origin;
    } catch (err) {
      return '';
    }
  }

  function findParentOrigin() {
    try {
      if (window.location.ancestorOrigins && window.location.ancestorOrigins.length) {
        var ancestor = normalizeOrigin(window.location.ancestorOrigins[0]);
        if (ancestor) return ancestor;
      }
    } catch (err) {
      /* ignore */
    }
    try {
      if (document.referrer) {
        var referrer = normalizeOrigin(document.referrer);
        if (referrer) return referrer;
      }
    } catch (err) {
      /* ignore */
    }
    return normalizeOrigin(queryOrigin);
  }

  var parentOrigin = findParentOrigin();

  function setState(state, text, detailText) {
    widget.classList.remove('solving', 'success', 'error');
    if (state) widget.classList.add(state);
    label.textContent = text;
    if (detailText !== undefined) {
      detail.textContent = detailText;
      detail.className = 'cg-detail' + (state === 'error' ? ' error' : state === 'success' ? ' success' : '');
    }
  }

  function post(message) {
    if (!parentOrigin || window.parent === window) return;
    try {
      window.parent.postMessage(message, parentOrigin);
    } catch (err) {
      /* ignore */
    }
  }

  function request(path, body) {
    return fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      credentials: 'same-origin'
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try {
          data = text ? JSON.parse(text) : null;
        } catch (err) {
          data = null;
        }
        if (!res.ok) {
          var error = new Error((data && data.message) || 'Request failed (' + res.status + ')');
          error.code = data && data.error;
          throw error;
        }
        return data;
      });
    });
  }

  function solve(salt, difficulty) {
    var prefix = new Array(difficulty + 1).join('0');
    var nonce = 0;
    var chunk = 4000;
    return new Promise(function (resolve, reject) {
      function step() {
        var end = nonce + chunk;
        for (; nonce < end; nonce += 1) {
          if (window.CGSha256(salt + nonce).slice(0, difficulty) === prefix) {
            resolve(nonce);
            return;
          }
          if (nonce > 100000000) {
            reject(new Error('Challenge took too long'));
            return;
          }
        }
        setTimeout(step, 0);
      }
      step();
    });
  }

  function run() {
    if (busy || verified) return;
    busy = true;
    setState('solving', 'Verifying you are human…', 'Solving a lightweight proof-of-work.');

    var challengePath = demo ? '/api/demo/challenge' : '/api/widget/challenge';
    var challengeBody = demo ? {} : { siteKey: siteKey, origin: parentOrigin };

    request(challengePath, challengeBody)
      .then(function (challenge) {
        return solve(challenge.salt, challenge.difficulty).then(function (nonce) {
          return { challenge: challenge, nonce: nonce };
        });
      })
      .then(function (solved) {
        var verifyPath = demo ? '/api/demo/verify' : '/api/widget/verify';
        var verifyBody = demo
          ? { challengeId: solved.challenge.id, nonce: solved.nonce }
          : { siteKey: siteKey, challengeId: solved.challenge.id, nonce: solved.nonce, origin: parentOrigin };
        return request(verifyPath, verifyBody);
      })
      .then(function (result) {
        verified = true;
        busy = false;
        if (demo) {
          setState('success', 'Verified — you are human', 'Built-in challenge · no cookies, no puzzles.');
          post({ source: 'captchagate', type: 'demo-verified' });
        } else {
          setState('success', 'Verified — you are human', 'Token issued. You can submit the form.');
          post({ source: 'captchagate', type: 'verified', token: result.token, expiresAt: result.expiresAt });
        }
      })
      .catch(function (err) {
        busy = false;
        verified = false;
        setState('error', 'Verification failed — retry', (err && err.message) || 'Something went wrong. Please try again.');
        post({ source: 'captchagate', type: 'error', message: (err && err.message) || 'verification_failed' });
      });
  }

  widget.addEventListener('click', run);

  if (demo) {
    setState(null, "I'm human", 'Click to try the live proof-of-work challenge.');
  } else if (!siteKey) {
    setState('error', 'Widget misconfigured', 'Missing site key. Add data-sitekey to the container.');
  } else {
    setState(null, "I'm human", '');
  }
})();
