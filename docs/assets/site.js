(function () {
  'use strict';

  /* 信任锚：正式签名证书 SHA-256（CN=GFsoft）。清单里的证书指纹必须与此一致。 */
  var TRUSTED_CERT_SHA256 = '71bd1ba491d6d3d0857503674b72bdced66e62f29849cf637b2ddc52440c167d';
  var OFFICIAL_REPO = 'https://github.com/GFsoftware-sys/jifeng-antivirus';
  var MAX_FILE_SIZE = 100 * 1024 * 1024;

  function byId(id) { return document.getElementById(id); }

  function clear(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function make(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function isSha256(s) {
    return typeof s === 'string' && /^[0-9a-fA-F]{64}$/.test(s);
  }

  /* 只允许 downloads/ 下的安全相对路径，杜绝 javascript:/data:/跨站注入。 */
  function isSafeRel(p) {
    return typeof p === 'string'
      && p.length > 0
      && p.length < 200
      && p.indexOf('\\') < 0
      && p.indexOf('..') < 0
      && p.charAt(0) !== '/'
      && /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(p)
      && p.indexOf('downloads/') === 0;
  }

  function baseName(p) {
    var i = p.lastIndexOf('/');
    return i >= 0 ? p.substring(i + 1) : p;
  }

  function fmtSize(n) {
    if (typeof n !== 'number' || !isFinite(n) || n <= 0) return '未知';
    if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }

  function toHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var h = bytes[i].toString(16);
      out += h.length === 1 ? '0' + h : h;
    }
    return out.toUpperCase();
  }

  function setStatus(el, cls, text) {
    if (!el) return;
    el.className = 'verify-status' + (cls ? ' ' + cls : '');
    el.textContent = text;
  }

  /* ---------- 页面交互 ---------- */

  function initUI() {
    var nav = byId('nav');
    var progress = byId('progress');
    var glow = byId('cursorGlow');
    var toast = byId('toast');

    function onScroll() {
      var y = window.scrollY || document.documentElement.scrollTop;
      if (nav) nav.classList.toggle('scrolled', y > 24);
      var h = document.documentElement.scrollHeight - window.innerHeight;
      if (progress) progress.style.width = (h > 0 ? (y / h * 100) : 0) + '%';
    }
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();

    if ('IntersectionObserver' in window) {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting) {
            e.target.classList.add('in');
            io.unobserve(e.target);
          }
        });
      }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
      Array.prototype.forEach.call(document.querySelectorAll('.reveal'), function (el) {
        io.observe(el);
      });
    } else {
      Array.prototype.forEach.call(document.querySelectorAll('.reveal'), function (el) {
        el.classList.add('in');
      });
    }

    var glowTimer = null;
    window.addEventListener('mousemove', function (e) {
      if (!glow || window.matchMedia('(pointer: coarse)').matches) return;
      glow.style.opacity = '1';
      glow.style.left = (e.clientX - 260) + 'px';
      glow.style.top = (e.clientY - 260) + 'px';
      clearTimeout(glowTimer);
      glowTimer = setTimeout(function () { glow.style.opacity = '0'; }, 900);
    });

    function copyText(text, message) {
      function done() {
        if (!toast) return;
        toast.textContent = message;
        toast.classList.add('on');
        setTimeout(function () { toast.classList.remove('on'); }, 1800);
      }
      function fallback() {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); done(); } catch (err) {}
        document.body.removeChild(ta);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(fallback);
      } else {
        fallback();
      }
    }

    var b1 = byId('copyQQ');
    var b2 = byId('copyQQFoot');
    if (b1) b1.addEventListener('click', function (e) { e.preventDefault(); copyText('1129514367', '已复制 QQ 群号'); });
    if (b2) b2.addEventListener('click', function (e) { e.preventDefault(); copyText('1129514367', '已复制 QQ 群号'); });

    var themeBtn = byId('themeToggle');
    var themeMeta = document.querySelector('meta[name="theme-color"]');
    function syncTheme() {
      var t = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
      if (themeBtn) {
        themeBtn.textContent = t === 'light' ? '☾ 暗色' : '☀ 亮色';
        themeBtn.setAttribute('aria-label', t === 'light' ? '切换到暗色模式' : '切换到亮色模式');
      }
      if (themeMeta) themeMeta.setAttribute('content', t === 'light' ? '#F6F6F8' : '#050506');
    }
    try {
      var stored = localStorage.getItem('jifeng-theme');
      document.documentElement.dataset.theme = stored === 'dark' ? 'dark' : 'light';
    } catch (e) {
      document.documentElement.dataset.theme = 'light';
    }
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
        document.documentElement.dataset.theme = next;
        try { localStorage.setItem('jifeng-theme', next); } catch (e) {}
        syncTheme();
      });
    }
    syncTheme();
  }

  /* ---------- 下载清单渲染与校验 ---------- */

  function showManifestError(text) {
    var box = byId('manifestError');
    if (box) {
      box.textContent = text;
      box.hidden = false;
    }
    var card = byId('dlCard');
    if (card) card.hidden = true;
  }

  function validateManifest(m) {
    if (!m || typeof m !== 'object') throw new Error('版本清单格式无效');
    if (m.schema !== 2) throw new Error('版本清单版本不受支持');
    var trusted = Array.isArray(m.trustedCertSha256)
      ? m.trustedCertSha256.map(function (s) { return String(s).toLowerCase(); })
      : [];
    if (trusted.indexOf(TRUSTED_CERT_SHA256) < 0) {
      throw new Error('清单中的签名指纹与站点内置信任锚不一致，页面可能被篡改，已停止提供下载');
    }
    var builds = Array.isArray(m.builds) ? m.builds.filter(function (b) {
      return b && typeof b.version === 'string' && isSha256(b.sha256)
        && isSha256(b.certSha256) && isSafeRel(b.file)
        && typeof b.size === 'number' && b.size > 0 && b.size <= MAX_FILE_SIZE;
    }) : [];
    if (!builds.length) throw new Error('清单中没有可用的官方构建');
    return builds;
  }

  function renderManifest(m, builds) {
    var card = byId('dlCard');
    if (card) card.hidden = false;
    var errBox = byId('manifestError');
    if (errBox) errBox.hidden = true;
    var buildCards = byId('buildCards');
    var fileList = byId('fileList');
    var dlBtns = byId('dlBtns');
    var certFp = byId('certFp');
    var fileHash = byId('fileHash');
    var verifyStatus = byId('verifyStatus');
    var historyBox = byId('historyBox');
    var extrasBox = byId('extrasBox');
    var noticeEl = byId('noticeEl');

    var selected = null;
    for (var i = 0; i < builds.length; i++) {
      if (builds[i].version === m.latest) { selected = builds[i]; break; }
    }
    if (!selected) selected = builds[0];

    if (certFp) certFp.textContent = TRUSTED_CERT_SHA256;
    if (noticeEl) noticeEl.textContent = typeof m.notice === 'string' ? m.notice : '';

    function isTrustedBuild(b) {
      return String(b.certSha256).toLowerCase() === TRUSTED_CERT_SHA256
        && b.signing !== 'debug';
    }

    function renderDetail() {
      if (!selected) return;
      var trustedBuild = isTrustedBuild(selected);

      if (fileList) {
        clear(fileList);
        var rows = [
          ['文件名', baseName(selected.file)],
          ['类型', 'APK · Android 程序'],
          ['大小', fmtSize(selected.size)],
          ['ABI', selected.abi || '未知'],
          ['签名', selected.signing === 'release' ? '正式签名（CN=GFsoft）' : String(selected.signing || '未知')],
          ['发布日期', selected.date || '未知']
        ];
        rows.forEach(function (r) {
          var row = make('div', 'file-row');
          row.appendChild(make('span', 'k', r[0]));
          row.appendChild(make('span', 'v', r[1]));
          fileList.appendChild(row);
        });
      }

      if (fileHash) fileHash.textContent = String(selected.sha256).toUpperCase();
      if (certFp) certFp.textContent = String(selected.certSha256 || '').toLowerCase();

      if (dlBtns) {
        clear(dlBtns);
        if (!trustedBuild) {
          setStatus(verifyStatus, 'err', '此构建的签名指纹与站点信任锚不一致，已禁止下载。请仅使用正式签名版本。');
        } else {
          var direct = make('a', 'btn primary', '直接下载 APK');
          direct.href = selected.file;
          direct.setAttribute('download', baseName(selected.file));
          direct.appendChild(make('span', 'arr', '↓'));
          dlBtns.appendChild(direct);

          var verifyBtn = make('button', 'btn ghost', '校验 SHA-256 并下载');
          verifyBtn.type = 'button';
          verifyBtn.addEventListener('click', function () {
            verifyAndDownload(selected, verifyStatus, verifyBtn);
          });
          dlBtns.appendChild(verifyBtn);

          var gh = make('a', 'btn ghost', 'GitHub Releases');
          gh.href = OFFICIAL_REPO + '/releases';
          gh.target = '_blank';
          gh.rel = 'noopener noreferrer';
          dlBtns.appendChild(gh);

          setStatus(verifyStatus, '', '建议使用「校验 SHA-256 并下载」：文件与官方清单不一致时会阻止保存。');
        }
      }
    }

    function renderCards() {
      if (!buildCards) return;
      clear(buildCards);
      builds.forEach(function (b) {
        var card = make('button', 'build-card' + (b === selected ? ' active' : ''));
        card.type = 'button';
        card.setAttribute('aria-pressed', b === selected ? 'true' : 'false');
        var ver = make('div', 'ver');
        ver.appendChild(make('span', '', b.version));
        ver.appendChild(make('span', 'tagline', b.channel === 'preview' ? '预览版' : '稳定版'));
        card.appendChild(ver);
        card.appendChild(make('div', 'meta', (b.date || '') + ' · ' + (b.abi || '') + ' · ' + fmtSize(b.size)));
        card.appendChild(make('div', 'meta', b.notes || ''));
        card.addEventListener('click', function () {
          selected = b;
          renderCards();
          renderDetail();
        });
        buildCards.appendChild(card);
      });
    }

    renderCards();
    renderDetail();

    if (historyBox) {
      clear(historyBox);
      var head = make('div', 'history-head');
      head.appendChild(make('span', '', '历史版本 SHA-256'));
      var link = make('a', '', 'versions.json');
      link.href = 'versions.json';
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      head.appendChild(link);
      historyBox.appendChild(head);

      var history = Array.isArray(m.history) ? m.history : [];
      if (history.length) {
        var table = document.createElement('table');
        var thead = document.createElement('thead');
        var hr = document.createElement('tr');
        ['版本', 'SHA-256', '日期', '签名'].forEach(function (t) { hr.appendChild(make('th', '', t)); });
        thead.appendChild(hr);
        table.appendChild(thead);
        var tbody = document.createElement('tbody');
        history.forEach(function (h) {
          if (!h || typeof h.version !== 'string' || !isSha256(h.sha256)) return;
          var tr = document.createElement('tr');
          tr.appendChild(make('td', '', h.version));
          var tdHash = document.createElement('td');
          tdHash.appendChild(make('code', '', String(h.sha256).toUpperCase()));
          tr.appendChild(tdHash);
          tr.appendChild(make('td', '', h.date || ''));
          tr.appendChild(make('td', '', h.signing === 'debug' ? 'Debug（旧测试版）' : (h.signing || '—')));
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        historyBox.appendChild(table);
      }
      var note = make('p', 'history-note', '旧版仅保留哈希记录；请优先安装正式签名的最新版。');
      historyBox.appendChild(note);
    }

    if (extrasBox) {
      clear(extrasBox);
      var extras = Array.isArray(m.extras) ? m.extras : [];
      var extraCount = 0;
      extras.forEach(function (x) {
        if (!x || typeof x.name !== 'string' || !isSafeRel(x.file) || !isSha256(x.sha256)) return;
        var row = make('div', 'extra-row');
        var left = make('div');
        left.appendChild(make('div', 'extra-name', x.name));
        if (x.desc) left.appendChild(make('div', 'extra-desc', x.desc));
        left.appendChild(make('span', 'extra-hash', 'SHA-256: ' + String(x.sha256).toUpperCase()));
        row.appendChild(left);
        var a = make('a', '', '下载 · ' + fmtSize(x.size));
        a.href = x.file;
        a.setAttribute('download', baseName(x.file));
        row.appendChild(a);
        extrasBox.appendChild(row);
        extraCount++;
      });
      extrasBox.hidden = extraCount === 0;
    }
  }

  function verifyAndDownload(build, statusEl, btn) {
    if (String(build.certSha256).toLowerCase() !== TRUSTED_CERT_SHA256 || build.signing === 'debug') {
      setStatus(statusEl, 'err', '此构建未通过官方签名指纹校验，已禁止下载。');
      return;
    }
    if (!isSafeRel(build.file) || !isSha256(build.sha256)) {
      setStatus(statusEl, 'err', '下载路径或哈希无效，已阻止下载。');
      return;
    }
    if (!window.crypto || !window.crypto.subtle || typeof TextDecoder === 'undefined') {
      setStatus(statusEl, 'err', '当前浏览器不支持 SHA-256 校验，请改用「直接下载」并手动核对哈希与签名指纹。');
      return;
    }
    if (btn) btn.disabled = true;
    setStatus(statusEl, 'busy', '正在下载并计算 SHA-256，请勿关闭页面…');
    fetch(build.file, { cache: 'no-store', credentials: 'same-origin' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.arrayBuffer();
      })
      .then(function (buf) {
        if (typeof build.size === 'number' && buf.byteLength !== build.size) {
          throw new Error('文件大小与官方清单不一致（' + buf.byteLength + ' / ' + build.size + '）');
        }
        return window.crypto.subtle.digest('SHA-256', buf).then(function (digest) {
          var hex = toHex(new Uint8Array(digest));
          if (hex !== String(build.sha256).toUpperCase()) {
            setStatus(statusEl, 'err',
              '校验失败：文件 SHA-256 与官方清单不一致，疑似被篡改或替换为锁机包，已阻止保存。');
            return;
          }
          setStatus(statusEl, 'ok', '校验通过：SHA-256 与官方清单一致，正在保存安装包…');
          var blob = new Blob([buf], { type: 'application/vnd.android.package-archive' });
          var url = URL.createObjectURL(blob);
          var a = document.createElement('a');
          a.href = url;
          a.download = baseName(build.file);
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
        });
      })
      .catch(function (err) {
        setStatus(statusEl, 'err', '下载或校验失败：' + (err && err.message ? err.message : '未知错误')
          + '。请检查网络，或改用 GitHub Releases 并手动核对 SHA-256。');
      })
      .then(function () {
        if (btn) btn.disabled = false;
      });
  }

  function loadManifest() {
    fetch('versions.json', { cache: 'no-store', credentials: 'same-origin' })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (m) {
        var builds = validateManifest(m);

        var host = (location.hostname || '').toLowerCase();
        var officialHosts = Array.isArray(m.officialHosts)
          ? m.officialHosts.map(function (h) { return String(h).toLowerCase(); })
          : [];
        var isOfficial = officialHosts.indexOf(host) >= 0 || host === 'localhost' || host === '127.0.0.1';
        if (!isOfficial) {
          var hostWarning = byId('hostWarning');
          if (hostWarning) {
            hostWarning.textContent = '当前访问域名（' + host + '）不在官方域名清单中，可能是镜像或仿冒站。'
              + '下载前请务必核对 SHA-256 与签名指纹；官方域名为 jifeng-av.cc.cd。';
            hostWarning.hidden = false;
          }
        }

        renderManifest(m, builds);
      })
      .catch(function (err) {
        showManifestError('无法加载或校验版本清单：' + (err && err.message ? err.message : '未知错误')
          + '。为安全起见已停止提供下载，请稍后重试或前往 GitHub Releases。');
      });
  }

  initUI();
  loadManifest();
})();
