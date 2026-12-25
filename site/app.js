/* Interactive tabs, copy buttons, tool filter & 10-lang auto-locale for Roshi's Google Messages MCP docs */
(function (global) {
  'use strict';

  var STORAGE_KEY = 'roshi-gmessages-site-lang';
  var SUPPORTED_LOCALES = ['en', 'es', 'fr', 'de', 'pt', 'ar', 'zh', 'ja', 'hi', 'vi'];
  var RTL_LOCALES = new Set(['ar']);
  var LOCALE_LABELS = {
    en: 'English',
    es: 'Español',
    fr: 'Français',
    de: 'Deutsch',
    pt: 'Português',
    ar: 'العربية',
    zh: '中文',
    ja: '日本語',
    hi: 'हिन्दी',
    vi: 'Tiếng Việt',
  };

  var I18N = {
    en: {
      skip_to_content: 'Skip to main content',
      lang_label: 'Select language',
      nav_overview: 'Overview',
      nav_capabilities: 'Capabilities',
      nav_workflows: 'Temple Friends',
      nav_privacy: 'Privacy & Vault',
      nav_tools: '28 Tools',
      nav_cli: 'CLI & Setup',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'Filter MCP tools',
      tool_filter_placeholder: 'Filter tools by name, category, or keyword…',
    },
    es: {
      skip_to_content: 'Saltar al contenido principal',
      lang_label: 'Seleccionar idioma',
      nav_overview: 'Resumen',
      nav_capabilities: 'Capacidades',
      nav_workflows: 'Amigos del Templo',
      nav_privacy: 'Privacidad y Bóveda',
      nav_tools: '28 Herramientas',
      nav_cli: 'CLI y Configuración',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'Filtrar herramientas MCP',
      tool_filter_placeholder: 'Filtrar herramientas por nombre, categoría o palabra clave…',
    },
    fr: {
      skip_to_content: 'Aller au contenu principal',
      lang_label: 'Choisir la langue',
      nav_overview: 'Aperçu',
      nav_capabilities: 'Capacités',
      nav_workflows: 'Amis du Temple',
      nav_privacy: 'Confidentialité & Coffre',
      nav_tools: '28 Outils',
      nav_cli: 'CLI & Configuration',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'Filtrer les outils MCP',
      tool_filter_placeholder: 'Filtrer les outils par nom, catégorie ou mot-clé…',
    },
    de: {
      skip_to_content: 'Zum Hauptinhalt springen',
      lang_label: 'Sprache wählen',
      nav_overview: 'Übersicht',
      nav_capabilities: 'Funktionen',
      nav_workflows: 'Tempelfreunde',
      nav_privacy: 'Datenschutz & Tresor',
      nav_tools: '28 Werkzeuge',
      nav_cli: 'CLI & Einrichtung',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'MCP-Werkzeuge filtern',
      tool_filter_placeholder: 'Werkzeuge nach Name, Kategorie oder Stichwort filtern…',
    },
    pt: {
      skip_to_content: 'Ir para o conteúdo principal',
      lang_label: 'Selecionar idioma',
      nav_overview: 'Visão Geral',
      nav_capabilities: 'Capacidades',
      nav_workflows: 'Amigos do Templo',
      nav_privacy: 'Privacidade e Cofre',
      nav_tools: '28 Ferramentas',
      nav_cli: 'CLI e Configuração',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'Filtrar ferramentas MCP',
      tool_filter_placeholder: 'Filtrar ferramentas por nome, categoria ou palavra-chave…',
    },
    ar: {
      skip_to_content: 'التخطي إلى المحتوى الرئيسي',
      lang_label: 'اختر اللغة',
      nav_overview: 'نظرة عامة',
      nav_capabilities: 'القدرات',
      nav_workflows: 'أصدقاء المعبد',
      nav_privacy: 'الخصوصية والخزنة',
      nav_tools: '28 أداة',
      nav_cli: 'واجهة الأوامر والإعداد',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'تصفية أدوات MCP',
      tool_filter_placeholder: 'تصفية الأدوات حسب الاسم أو الفئة أو الكلمة الرئيسية…',
    },
    zh: {
      skip_to_content: '跳至主要内容',
      lang_label: '选择语言',
      nav_overview: '概览',
      nav_capabilities: '核心能力',
      nav_workflows: '寺友工作流',
      nav_privacy: '隐私与保险库',
      nav_tools: '28 个工具',
      nav_cli: '命令行与安装',
      nav_github: 'GitHub ↗',
      tool_filter_label: '筛选 MCP 工具',
      tool_filter_placeholder: '按名称、类别或关键词筛选工具…',
    },
    ja: {
      skip_to_content: 'メインコンテンツへスキップ',
      lang_label: '言語を選択',
      nav_overview: '概要',
      nav_capabilities: '機能',
      nav_workflows: '寺の仲間たち',
      nav_privacy: 'プライバシーと保管庫',
      nav_tools: '28 ツール',
      nav_cli: 'CLI とセットアップ',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'MCP ツールを絞り込む',
      tool_filter_placeholder: '名前・カテゴリ・キーワードでツールを絞り込む…',
    },
    hi: {
      skip_to_content: 'मुख्य सामग्री पर जाएँ',
      lang_label: 'भाषा चुनें',
      nav_overview: 'सारांश',
      nav_capabilities: 'क्षमताएँ',
      nav_workflows: 'मंदिर मित्र',
      nav_privacy: 'गोपनीयता और वॉल्ट',
      nav_tools: '28 टूल्स',
      nav_cli: 'CLI और सेटअप',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'MCP टूल्स फ़िल्टर करें',
      tool_filter_placeholder: 'नाम, श्रेणी या कीवर्ड से टूल्स फ़िल्टर करें…',
    },
    vi: {
      skip_to_content: 'Chuyển đến nội dung chính',
      lang_label: 'Chọn ngôn ngữ',
      nav_overview: 'Tổng quan',
      nav_capabilities: 'Tính năng',
      nav_workflows: 'Bạn Hữu Chùa',
      nav_privacy: 'Quyền riêng tư & Kho',
      nav_tools: '28 Công cụ',
      nav_cli: 'CLI & Cài đặt',
      nav_github: 'GitHub ↗',
      tool_filter_label: 'Lọc công cụ MCP',
      tool_filter_placeholder: 'Lọc công cụ theo tên, danh mục hoặc từ khóa…',
    },
  };

  function normalizeLocaleTag(tag) {
    if (!tag || typeof tag !== 'string') return '';
    var cleaned = tag.trim().replace(/_/g, '-');
    if (!cleaned) return '';
    try {
      if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {
        var loc = new Intl.Locale(cleaned);
        var base = String(loc.language || '').toLowerCase();
        if (SUPPORTED_LOCALES.indexOf(base) !== -1) return base;
      }
    } catch (_) {}
    var fallback = cleaned.split('-')[0].toLowerCase();
    return SUPPORTED_LOCALES.indexOf(fallback) !== -1 ? fallback : '';
  }

  function resolveInitialLocale(opts) {
    opts = opts || {};
    try {
      if (opts.search && typeof URLSearchParams === 'function') {
        var qp = new URLSearchParams(opts.search).get('lang');
        var qNorm = normalizeLocaleTag(qp);
        if (qNorm) return qNorm;
      }
    } catch (_) {}
    var sNorm = normalizeLocaleTag(opts.storageLang);
    if (sNorm) return sNorm;
    var langs = Array.isArray(opts.navigatorLanguages) ? opts.navigatorLanguages : [];
    for (var i = 0; i < langs.length; i += 1) {
      var n = normalizeLocaleTag(langs[i]);
      if (n) return n;
    }
    return 'en';
  }

  function getBrowserLanguages() {
    if (typeof navigator === 'undefined') return ['en'];
    var list = [];
    if (Array.isArray(navigator.languages)) {
      list = list.concat(navigator.languages);
    }
    if (navigator.language) {
      list.push(navigator.language);
    }
    return list;
  }

  function ensureLiveAnnouncer(doc) {
    var existing = doc.getElementById('site-i18n-status');
    if (existing) return existing;
    var el = doc.createElement('span');
    el.id = 'site-i18n-status';
    el.className = 'sr-only';
    el.setAttribute('aria-live', 'polite');
    el.setAttribute('role', 'status');
    if (doc.body) doc.body.appendChild(el);
    return el;
  }

  function ensureLangSwitcher(doc, currentLocale, onChange) {
    var header = doc.querySelector('header.site-header .header-inner') || doc.querySelector('header.site-header');
    if (!header) return null;
    var select = doc.getElementById('site-lang-select');
    if (!select) {
      var wrap = doc.createElement('div');
      wrap.className = 'site-lang-bar';
      var lbl = doc.createElement('label');
      lbl.setAttribute('for', 'site-lang-select');
      lbl.className = 'sr-only';
      lbl.setAttribute('data-i18n', 'lang_label');
      lbl.textContent = I18N[currentLocale].lang_label;

      select = doc.createElement('select');
      select.id = 'site-lang-select';
      select.className = 'site-lang-select';
      select.setAttribute('aria-label', I18N[currentLocale].lang_label);

      for (var i = 0; i < SUPPORTED_LOCALES.length; i += 1) {
        var code = SUPPORTED_LOCALES[i];
        var opt = doc.createElement('option');
        opt.value = code;
        opt.textContent = LOCALE_LABELS[code] || code.toUpperCase();
        select.appendChild(opt);
      }

      wrap.appendChild(lbl);
      wrap.appendChild(select);
      header.appendChild(wrap);
      select.addEventListener('change', function () {
        onChange(select.value);
      });
    }
    select.value = currentLocale;
    return select;
  }

  function applyLocale(doc, locale, announce) {
    var safeLocale = normalizeLocaleTag(locale) || 'en';
    var dict = I18N[safeLocale] || I18N.en;
    doc.documentElement.lang = safeLocale;
    doc.documentElement.dir = RTL_LOCALES.has(safeLocale) ? 'rtl' : 'ltr';

    var nodes = doc.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i += 1) {
      var node = nodes[i];
      var key = node.getAttribute('data-i18n');
      if (key && dict[key]) {
        node.textContent = dict[key];
      }
    }

    var placeholders = doc.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < placeholders.length; j += 1) {
      var pNode = placeholders[j];
      var pKey = pNode.getAttribute('data-i18n-placeholder');
      if (pKey && dict[pKey]) {
        pNode.setAttribute('placeholder', dict[pKey]);
      }
    }

    var select = doc.getElementById('site-lang-select');
    if (select) {
      select.value = safeLocale;
      select.setAttribute('aria-label', dict.lang_label || 'Select language');
    }

    if (announce) {
      var statusEl = ensureLiveAnnouncer(doc);
      if (statusEl) {
        statusEl.textContent = (LOCALE_LABELS[safeLocale] || safeLocale) + ' (' + safeLocale + ')';
      }
    }
    return safeLocale;
  }

  function initInteractiveWidgets() {
    var stored = '';
    try { stored = window.localStorage.getItem(STORAGE_KEY) || ''; } catch (_) {}
    var initial = resolveInitialLocale({
      search: window.location ? window.location.search : '',
      storageLang: stored,
      navigatorLanguages: getBrowserLanguages(),
    });
    ensureLangSwitcher(document, initial, function (nextLocale) {
      var chosen = applyLocale(document, nextLocale, true);
      try { window.localStorage.setItem(STORAGE_KEY, chosen); } catch (_) {}
    });
    applyLocale(document, initial, false);

    var filterInput = document.getElementById('tool-filter');
    if (filterInput) {
      var rows = Array.prototype.slice.call(document.querySelectorAll('[data-tool-row]'));
      var statusEl = document.getElementById('filter-status');
      var updateFilter = function () {
        var q = filterInput.value.trim().toLowerCase();
        var visible = 0;
        rows.forEach(function (row) {
          var hide = q.length > 0 && row.textContent.toLowerCase().indexOf(q) === -1;
          row.hidden = hide;
          if (!hide) visible += 1;
        });
        if (statusEl) {
          statusEl.textContent = visible + ' matching tools';
        }
      };
      filterInput.addEventListener('input', updateFilter);
    }

    var tabButtons = Array.prototype.slice.call(document.querySelectorAll('[data-install-tab]'));
    var tabPanels = Array.prototype.slice.call(document.querySelectorAll('[data-install-panel]'));
    if (tabButtons.length && tabPanels.length) {
      var activateTab = function (btn, moveFocus) {
        var target = btn.getAttribute('data-install-tab');
        tabButtons.forEach(function (b) {
          b.setAttribute('aria-selected', b === btn ? 'true' : 'false');
        });
        tabPanels.forEach(function (panel) {
          panel.hidden = panel.getAttribute('data-install-panel') !== target;
        });
        if (moveFocus) btn.focus();
      };
      tabButtons.forEach(function (btn, idx) {
        btn.addEventListener('click', function () { activateTab(btn, false); });
        btn.addEventListener('keydown', function (ev) {
          var nextIdx = -1;
          if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % tabButtons.length;
          else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
          else if (ev.key === 'Home') nextIdx = 0;
          else if (ev.key === 'End') nextIdx = tabButtons.length - 1;
          if (nextIdx !== -1) {
            ev.preventDefault();
            activateTab(tabButtons[nextIdx], true);
          }
        });
      });
    }

    document.querySelectorAll('[data-copy-target]').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        var sel = btn.getAttribute('data-copy-target');
        var target = sel ? document.querySelector(sel) : null;
        if (!target) return;
        var text = target.textContent.trim();
        try {
          await navigator.clipboard.writeText(text);
          var orig = btn.textContent;
          btn.textContent = 'Copied!';
          setTimeout(function () { btn.textContent = orig; }, 1400);
        } catch (_) {}
      });
    });
  }

  global.RoshiGoogleMessagesSiteI18n = {
    SUPPORTED_LOCALES: SUPPORTED_LOCALES.slice(),
    RTL_LOCALES: ['ar'],
    normalizeLocaleTag: normalizeLocaleTag,
    resolveInitialLocale: resolveInitialLocale,
  };

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initInteractiveWidgets);
    } else {
      initInteractiveWidgets();
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
