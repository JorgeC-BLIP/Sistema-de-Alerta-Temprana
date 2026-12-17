/**
 * AlertaSafe EC — Sistema de Alerta Temprana de Phishing Localizado
 * Arquitectura Modular:
 *  1. Utilidades de Seguridad y Criptografía (XSS, SHA-256, Parsing URL)
 *  2. Gestión de Tema Claro / Oscuro (CSS Variables + localStorage + prefers-color-scheme)
 *  3. Estado Global de la Aplicación
 *  4. Navegación, Notificaciones Toast y Modales
 *  5. Autenticación, Roles (RBAC) y 2FA (TOTP)
 *  6. Motor Heurístico de Análisis de URLs (< 2.0s)
 *  7. Simulador Interactivo de Extensión Manifest V3
 *  8. Módulo de Reporte Multi-Canal con Carga de Capturas
 *  9. Panel de Moderación y Lista Negra Global
 * 10. Bitácora Inmutable SHA-256 y Exportación CSV
 * 11. Inicialización y Eventos
 */

'use strict';

// ============================================================================
// 1. UTILIDADES DE SEGURIDAD Y CRIPTOGRAFÍA
// ============================================================================

/**
 * Escapa caracteres HTML para prevenir XSS al renderizar entradas de usuario.
 * @param {string} value
 * @returns {string}
 */
function escapeHTML(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

/**
 * Implementación pura en JS de SHA-256 como respaldo en contextos sin crypto.subtle.
 * @param {string} ascii
 * @returns {string}
 */
function sha256Fallback(ascii) {
    const rightRotate = (value, amount) => (value >>> amount) | (value << (32 - amount));
    const mathPow = Math.pow;
    const maxWord = mathPow(2, 32);
    const words = [];
    const asciiBitLength = ascii.length * 8;
    const hash = [];
    const k = [];
    let primeCounter = 0;
    const isComposite = {};

    for (let candidate = 2; primeCounter < 64; candidate++) {
        if (!isComposite[candidate]) {
            for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
            hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
            k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
        }
    }

    ascii += '\x80';
    while ((ascii.length % 64) - 56) ascii += '\x00';
    for (let i = 0; i < ascii.length; i++) {
        const j = ascii.charCodeAt(i);
        if (j >> 8) return '';
        words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;

    for (let j = 0; j < words.length;) {
        const w = words.slice(j, (j += 16));
        const oldHash = hash.slice(0);

        for (let i = 0; i < 64; i++) {
            const w15 = w[i - 15];
            const w2 = w[i - 2];
            const a = hash[0];
            const e = hash[4];
            const temp1 =
                hash[7] +
                (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
                ((e & hash[5]) ^ (~e & hash[6])) +
                k[i] +
                (w[i] = i < 16
                    ? w[i]
                    : (w[i - 16] +
                        (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                        w[i - 7] +
                        (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
            const temp2 =
                (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
                ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

            hash.unshift((temp1 + temp2) | 0);
            hash[4] = (hash[4] + temp1) | 0;
            hash.pop();
        }
        for (let i = 0; i < 8; i++) {
            hash[i] = (hash[i] + oldHash[i]) | 0;
        }
    }

    let result = '';
    for (let i = 0; i < 8; i++) {
        for (let j = 3; j + 1; j--) {
            const b = (hash[i] >> (j * 8)) & 255;
            result += (b < 16 ? '0' : '') + b.toString(16);
        }
    }
    return result;
}

/**
 * Calcula el digest SHA-256 usando Web Crypto API o el respaldo determinístico.
 * @param {string} message
 * @returns {Promise<string>}
 */
async function sha256(message) {
    if (window.crypto && window.crypto.subtle) {
        try {
            const msgBuffer = new TextEncoder().encode(message);
            const hashBuffer = await window.crypto.subtle.digest('SHA-256', msgBuffer);
            const hashArray = Array.from(new Uint8Array(hashBuffer));
            return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
        } catch {
            // Continúa al fallback si el contexto restringe subtle
        }
    }
    const utf8 = unescape(encodeURIComponent(message));
    return sha256Fallback(utf8);
}

function parseNormalizedUrl(rawUrl) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return null;
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
    try {
        return new URL(withScheme);
    } catch {
        return null;
    }
}

function extractHost(rawUrl) {
    const parsed = parseNormalizedUrl(rawUrl);
    if (parsed && parsed.hostname) {
        return parsed.hostname.toLowerCase().replace(/^www\./, '');
    }
    return String(rawUrl || '').toLowerCase().trim();
}

// ============================================================================
// 2. GESTIÓN DE TEMA (CLARO / OSCURO)
// ============================================================================

const THEME_STORAGE_KEY = 'alertasafe-theme';

/**
 * Obtiene el tema preferido desde localStorage o prefers-color-scheme.
 * @returns {'light'|'dark'}
 */
function getPreferredTheme() {
    try {
        const stored = localStorage.getItem(THEME_STORAGE_KEY);
        if (stored === 'dark' || stored === 'light') return stored;
    } catch {
        // Ignora errores de acceso a localStorage
    }
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    return prefersDark ? 'dark' : 'light';
}

/**
 * Aplica el tema al documento y sincroniza el botón de alternancia.
 * @param {'light'|'dark'} theme
 * @param {boolean} persist
 */
function applyTheme(theme, persist = false) {
    const root = document.documentElement;
    if (theme === 'dark') {
        root.setAttribute('data-theme', 'dark');
    } else {
        root.removeAttribute('data-theme');
    }

    if (persist) {
        try {
            localStorage.setItem(THEME_STORAGE_KEY, theme);
        } catch {
            // Ignora errores si localStorage está bloqueado
        }
    }

    const toggleBtn = document.getElementById('btn-theme-toggle');
    const icon = document.getElementById('theme-icon');
    const isDark = theme === 'dark';

    if (icon) {
        icon.className = isDark ? 'fa-solid fa-sun text-xs' : 'fa-solid fa-moon text-xs';
    }
    if (toggleBtn) {
        toggleBtn.setAttribute('aria-pressed', String(isDark));
        toggleBtn.setAttribute('aria-label', isDark ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro');
        toggleBtn.setAttribute('title', isDark ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro');
    }
}

/**
 * Alterna entre Tema Claro y Tema Oscuro.
 */
function toggleTheme() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const nextTheme = isDark ? 'light' : 'dark';
    applyTheme(nextTheme, true);
    showToast(
        nextTheme === 'dark' ? 'Tema oscuro activado.' : 'Tema claro activado.',
        'info'
    );
}

// ============================================================================
// 3. ESTADO GLOBAL DE LA APLICACIÓN
// ============================================================================

const DEMO_TOTP_CODE = '482910';

const DEFAULT_USERS = {
    'admin@alertasafe.ec': {
        name: 'Ing. Sofía Andrade',
        email: 'admin@alertasafe.ec',
        password: 'Admin2026!',
        role: 'Administrador'
    },
    'analista@alertasafe.ec': {
        name: 'Analista SOC Javier Mora',
        email: 'analista@alertasafe.ec',
        password: 'Analista2026!',
        role: 'Moderador/Analista'
    },
    'usuario@alertasafe.ec': {
        name: 'Carlos Mendoza',
        email: 'usuario@alertasafe.ec',
        password: 'Usuario2026!',
        role: 'Usuario Reportador'
    }
};

const appState = {
    currentUser: {
        name: 'Invitado',
        email: 'usuario@alertasafe.ec',
        role: 'Usuario Reportador'
    },
    pendingAuth: null,
    authMode: 'login',
    blockedCount: 142,
    modStatusFilter: 'ALL',
    lastAnalyzedUrl: '',
    currentScreenshotData: '',
    users: { ...DEFAULT_USERS },
    knownBlacklist: [
        'banco-pichincha-bloqueo-urgente.xyz',
        'bono-solidario-ec.xyz',
        'premio-supermaxi-2026.top',
        'yape-bono-seguro.pe.top'
    ],
    verifiedSafeDomains: [
        'gob.ec',
        'sri.gob.ec',
        'iess.gob.ec',
        'bancopichincha.com',
        'bancoguayaquil.com',
        'produbanco.com',
        'gob.pe',
        'gov.co'
    ],
    reports: [
        {
            id: 'REP-104',
            url: 'http://banco-pichincha-bloqueo-urgente.xyz/login',
            channel: 'SMS (Smishing)',
            context: 'Su cuenta ha sido bloqueada temporalmente. Ingrese aquí para desbloquear.',
            riskScore: 95,
            status: 'Phishing Confirmado',
            screenshot: ''
        },
        {
            id: 'REP-105',
            url: 'https://bit.ly/bono-gobierno-ec-2026',
            channel: 'WhatsApp',
            context: 'Reclame su bono solidario de $150 antes de las 24h.',
            riskScore: 68,
            status: 'En Revisión',
            screenshot: ''
        },
        {
            id: 'REP-106',
            url: 'http://premio-supermaxi-2026.top/canje',
            channel: 'WhatsApp',
            context: '¡Felicidades! Ganaste una orden de compra de $200.',
            riskScore: 90,
            status: 'En Revisión',
            screenshot: ''
        },
        {
            id: 'REP-107',
            url: 'https://www.gob.ec',
            channel: 'Web',
            context: 'Portal oficial de trámites ciudadanos verificado.',
            riskScore: 5,
            status: 'Sitio Seguro',
            screenshot: ''
        }
    ],
    auditLogs: []
};

// ============================================================================
// 4. NAVEGACIÓN, NOTIFICACIONES TOAST Y MODALES
// ============================================================================

/**
 * Muestra una notificación tipo toast adaptada al tema actual.
 * @param {string} message
 * @param {'info'|'success'|'warning'|'error'} type
 */
function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const variantClass = {
        success: 'is-safe',
        error: 'is-danger',
        warning: 'is-warn',
        info: 'is-info'
    };

    const icons = {
        success: 'fa-circle-check sem-text-safe',
        error: 'fa-circle-exclamation sem-text-danger',
        warning: 'fa-triangle-exclamation sem-text-warn',
        info: 'fa-circle-info text-sub'
    };

    const toast = document.createElement('div');
    toast.className = `toast-card pointer-events-auto flex items-start gap-3 p-3.5 rounded-xl ${variantClass[type] || 'is-info'}`;
    toast.innerHTML = `
        <i class="fa-solid ${icons[type] || icons.info} mt-0.5 text-sm shrink-0"></i>
        <div class="text-xs font-medium leading-relaxed text-sub">${message}</div>
    `;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateX(12px)';
        setTimeout(() => toast.remove(), 260);
    }, 3500);
}

/**
 * Cambia entre las pestañas principales con animación suave.
 * @param {'scanner'|'moderation'|'audit'} tabName
 */
function switchTab(tabName) {
    const tabs = ['scanner', 'moderation', 'audit'];

    tabs.forEach(t => {
        const section = document.getElementById(`tab-${t}`);
        if (section) section.classList.add('hidden');

        const navBtn = document.getElementById(`nav-${t}`);
        if (navBtn) navBtn.classList.remove('is-active');

        const mobBtn = document.getElementById(`mob-${t}`);
        if (mobBtn) mobBtn.classList.remove('is-active');
    });

    const activeSection = document.getElementById(`tab-${tabName}`);
    if (activeSection) {
        activeSection.classList.remove('hidden', 'animate-fade-in');
        void activeSection.offsetWidth;
        activeSection.classList.add('animate-fade-in');
    }

    const activeNav = document.getElementById(`nav-${tabName}`);
    if (activeNav) activeNav.classList.add('is-active');

    const activeMob = document.getElementById(`mob-${tabName}`);
    if (activeMob) activeMob.classList.add('is-active');
}

// ============================================================================
// 5. AUTENTICACIÓN, ROLES (RBAC) Y 2FA (TOTP)
// ============================================================================

function syncRoleUI() {
    const role = appState.currentUser.role;
    const roleSelector = document.getElementById('role-selector');
    const modRoleLabel = document.getElementById('mod-role-label');
    const modLockIcon = document.getElementById('mod-lock-icon');
    const btnQuickElevate = document.getElementById('btn-quick-elevate');
    const authUserLabel = document.getElementById('auth-user-label');

    if (roleSelector) roleSelector.value = role;
    if (modRoleLabel) modRoleLabel.textContent = role;

    const isPrivileged = role !== 'Usuario Reportador';
    if (modLockIcon) {
        modLockIcon.className = isPrivileged
            ? 'fa-solid fa-unlock sem-text-safe'
            : 'fa-solid fa-lock text-dim';
    }
    if (btnQuickElevate) {
        btnQuickElevate.classList.toggle('hidden', isPrivileged);
    }
    if (authUserLabel) {
        authUserLabel.textContent = appState.currentUser.email.split('@')[0];
    }

    renderModerationTable();
}

function openAuthModal() {
    const modal = document.getElementById('modal-auth');
    if (!modal) return;
    modal.classList.remove('hidden');
    modal.classList.add('flex');
}

function closeAuthModal() {
    const modal = document.getElementById('modal-auth');
    if (!modal) return;
    modal.classList.add('hidden');
    modal.classList.remove('flex');
}

function switchAuthMode(mode) {
    appState.authMode = mode;
    const isReg = mode === 'register';

    document.getElementById('auth-name-wrap').classList.toggle('hidden', !isReg);
    document.getElementById('auth-role-wrap').classList.toggle('hidden', !isReg);
    document.getElementById('auth-submit-btn').textContent = isReg ? 'Crear Cuenta' : 'Ingresar al Sistema';

    document.getElementById('auth-tab-login').classList.toggle('is-active', !isReg);
    document.getElementById('auth-tab-register').classList.toggle('is-active', isReg);
}

function fillCreds(email, password) {
    switchAuthMode('login');
    document.getElementById('auth-email').value = email;
    document.getElementById('auth-password').value = password;
}

async function handleAuthSubmit(event) {
    event.preventDefault();
    const email = document.getElementById('auth-email').value.trim().toLowerCase();
    const password = document.getElementById('auth-password').value;
    const nameInput = document.getElementById('auth-name').value.trim();

    if (appState.authMode === 'register') {
        const selectedRole = document.getElementById('auth-register-role').value;
        const displayName = nameInput || email.split('@')[0];

        if (appState.users[email]) {
            showToast('Ese correo ya está registrado. Inicia sesión con tus credenciales.', 'warning');
            switchAuthMode('login');
            return;
        }

        appState.users[email] = { name: displayName, email, password, role: selectedRole };
        closeAuthModal();
        await addAuditLog('REGISTRO_USUARIO', `Cuenta creada para ${email} (rol: ${selectedRole})`);

        if (selectedRole === 'Usuario Reportador') {
            appState.currentUser = { name: displayName, email, role: selectedRole };
            syncRoleUI();
            showToast(`Cuenta registrada e iniciada para <strong>${escapeHTML(email)}</strong>.`, 'success');
        } else {
            open2FAModal({ name: displayName, email, role: selectedRole });
        }
        return;
    }

    const existing = appState.users[email];
    if (existing && existing.password !== password) {
        showToast('Contraseña incorrecta. Usa el recuadro de credenciales de prueba.', 'error');
        await addAuditLog('LOGIN_FALLIDO', `Intento fallido de inicio de sesión para ${email}`);
        return;
    }

    const userRecord = existing || { name: email.split('@')[0], email, role: 'Usuario Reportador' };
    closeAuthModal();

    if (userRecord.role === 'Usuario Reportador') {
        appState.currentUser = { ...userRecord };
        syncRoleUI();
        await addAuditLog('LOGIN_EXITOSO', `Inicio de sesión estándar: ${email}`);
        showToast(`Sesión iniciada como <strong>${escapeHTML(email)}</strong>.`, 'success');
    } else {
        open2FAModal(userRecord);
    }
}

function handleRoleChange(newRole) {
    if (newRole === appState.currentUser.role) return;

    if (newRole === 'Usuario Reportador') {
        appState.currentUser = {
            name: 'Carlos Mendoza',
            email: 'usuario@alertasafe.ec',
            role: 'Usuario Reportador'
        };
        syncRoleUI();
        addAuditLog('CAMBIO_ROL', 'Sesión cambiada a Usuario Reportador');
        showToast('Sesión cambiada a <strong>Usuario Reportador</strong>.', 'info');
        return;
    }

    const mappedEmail = newRole === 'Administrador' ? 'admin@alertasafe.ec' : 'analista@alertasafe.ec';
    const mappedName = appState.users[mappedEmail]?.name || newRole;

    open2FAModal({ name: mappedName, email: mappedEmail, role: newRole });
}

function open2FAModal(pendingUser) {
    appState.pendingAuth = pendingUser;
    document.getElementById('modal-2fa-role').textContent = pendingUser.role;
    document.getElementById('input-2fa-code').value = DEMO_TOTP_CODE;

    const modal = document.getElementById('modal-2fa');
    modal.classList.remove('hidden');
    modal.classList.add('flex');
    setTimeout(() => document.getElementById('input-2fa-code').focus(), 50);
}

function close2FAModal() {
    const modal = document.getElementById('modal-2fa');
    modal.classList.add('hidden');
    modal.classList.remove('flex');
    appState.pendingAuth = null;
    document.getElementById('role-selector').value = appState.currentUser.role;
}

async function handle2FASubmit(event) {
    event.preventDefault();
    await verify2FA();
}

async function verify2FA() {
    const code = document.getElementById('input-2fa-code').value.trim();
    if (!appState.pendingAuth) {
        close2FAModal();
        return;
    }

    if (code === DEMO_TOTP_CODE) {
        appState.currentUser = { ...appState.pendingAuth };
        appState.pendingAuth = null;

        document.getElementById('modal-2fa').classList.add('hidden');
        document.getElementById('modal-2fa').classList.remove('flex');

        syncRoleUI();
        await addAuditLog(
            'LOGIN_2FA_EXITOSO',
            `Autenticación TOTP válida para ${appState.currentUser.email} (${appState.currentUser.role})`
        );
        showToast(
            `Acceso concedido como <strong>${escapeHTML(appState.currentUser.role)}</strong> (2FA verificado).`,
            'success'
        );
    } else {
        await addAuditLog('LOGIN_2FA_FALLIDO', `Código TOTP inválido ingresado para ${appState.pendingAuth.role}`);
        showToast(`Código 2FA inválido. Usa <strong>${DEMO_TOTP_CODE}</strong> para la evaluación.`, 'error');
    }
}

function startTotpClock() {
    const timerEl = document.getElementById('totp-timer');
    if (!timerEl) return;
    setInterval(() => {
        const remaining = 30 - (Math.floor(Date.now() / 1000) % 30);
        timerEl.textContent = `${remaining}s`;
    }, 1000);
}

// ============================================================================
// 6. MOTOR AUTOMÁTICO DE ANÁLISIS DE URLs (< 2.0 SEGUNDOS)
// ============================================================================

const SHORTENER_DOMAINS = [
    'bit.ly', 'tinyurl.com', 'is.gd', 't.co', 'cutt.ly',
    'ow.ly', 'rb.gy', 'shorturl.at', 'wa.me'
];

const LURE_KEYWORDS = [
    'bono', 'subsidio', 'bloqueo', 'urgente', 'banco', 'pichincha',
    'guayaquil', 'produbanco', 'pacifico', 'bancolombia', 'nequi',
    'daviplata', 'bcp', 'yape', 'plin', 'premio', 'supermaxi',
    'multa', 'sri', 'iess', 'canje', 'validar', 'login', 'actualizar'
];

const RISKY_TLDS = ['.xyz', '.top', '.click', '.info', '.online', '.shop', '.tk', '.ml'];

function quickAnalyze(url) {
    const input = document.getElementById('url-input');
    input.value = url;
    document.getElementById('analyze-form').requestSubmit();
}

function prefillReportFromScan() {
    if (!appState.lastAnalyzedUrl) return;
    const reportUrlInput = document.getElementById('report-url');
    reportUrlInput.value = appState.lastAnalyzedUrl;
    reportUrlInput.focus();
    reportUrlInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
    showToast('URL copiada al formulario de reporte.', 'info');
}

function evaluateUrlHeuristics(rawUrl) {
    const lowerUrl = rawUrl.toLowerCase();
    const parsed = parseNormalizedUrl(rawUrl);
    const host = extractHost(rawUrl);

    const isOfficialSafe = appState.verifiedSafeDomains.some(
        safe => host === safe || host.endsWith(`.${safe}`)
    );

    const inBlacklist = appState.knownBlacklist.some(
        bad => host === bad || host.endsWith(`.${bad}`) || lowerUrl.includes(bad)
    );

    const hasHttps = lowerUrl.startsWith('https://');
    const sslValid = hasHttps && !inBlacklist;

    const isShortener = SHORTENER_DOMAINS.some(s => host === s || host.endsWith(`.${s}`));
    const hasRedirectParam = /[?&](url|redirect|next|dest|target)=/i.test(lowerUrl);
    const hasRedirects = isShortener || hasRedirectParam;
    const redirectHops = isShortener ? 3 : (hasRedirectParam ? 2 : 0);

    const matchedKeywords = LURE_KEYWORDS.filter(k => lowerUrl.includes(k));
    const isRiskyTld = RISKY_TLDS.some(t => host.endsWith(t));
    const isLatamTld = /\.(ec|co|pe)$/i.test(host);
    const hasIpLiteral = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    const hasAtSymbol = rawUrl.includes('@');
    const hasPunycode = host.includes('xn--');
    const manyHyphens = (host.match(/-/g) || []).length >= 2;

    const structureSuspicious =
        !isOfficialSafe &&
        (matchedKeywords.length > 0 || isRiskyTld || hasIpLiteral || hasAtSymbol || hasPunycode || manyHyphens);

    let domainAgeText = '4 años';
    let isNewDomain = false;
    if (isOfficialSafe) {
        domainAgeText = '12 años (Oficial)';
    } else if (inBlacklist || isRiskyTld || (isLatamTld && matchedKeywords.length > 0)) {
        domainAgeText = '4 días (Recién creado)';
        isNewDomain = true;
    } else if (isShortener) {
        domainAgeText = 'Acortador externo';
    } else if (manyHyphens || matchedKeywords.length > 0) {
        domainAgeText = '11 días (Reciente)';
        isNewDomain = true;
    }

    let htmlSignature = 'Original / Limpio';
    let htmlStatus = 'safe';
    if (inBlacklist || (!isOfficialSafe && matchedKeywords.length >= 2)) {
        htmlSignature = 'Clon Bancario / Señuelo';
        htmlStatus = 'danger';
    } else if (hasRedirects || (!isOfficialSafe && matchedKeywords.length === 1)) {
        htmlSignature = 'Redirección / Formulario';
        htmlStatus = 'warn';
    }

    let score = 4;
    if (isOfficialSafe && !inBlacklist) {
        score = hasHttps ? 4 : 18;
    } else {
        if (inBlacklist) score += 88;
        if (!hasHttps) score += 20;
        if (hasRedirects) score += 32;
        if (matchedKeywords.length > 0) score += Math.min(42, matchedKeywords.length * 16);
        if (isRiskyTld) score += 22;
        if (isNewDomain) score += 15;
        if (hasIpLiteral || hasAtSymbol || hasPunycode) score += 28;
        if (manyHyphens) score += 12;
    }
    score = Math.min(100, Math.max(0, score));

    const findings = [];
    if (inBlacklist) findings.push('Coincidencia exacta en la Lista Negra Global de AlertaSafe EC.');
    if (!hasHttps) findings.push('Conexión sin cifrado HTTPS (tráfico vulnerable a intercepción).');
    if (hasRedirects) {
        findings.push(
            isShortener
                ? `Acortador detectado (${host}): ${redirectHops} redirecciones simuladas hacia dominio externo.`
                : `Parámetro de redirección detectado (${redirectHops} saltos).`
        );
    }
    if (!isOfficialSafe && matchedKeywords.length > 0) {
        findings.push(`Palabras clave de señuelo local detectadas: ${matchedKeywords.slice(0, 4).join(', ')}.`);
    }
    if (isNewDomain) findings.push(`Whois simulado: dominio registrado recientemente (${domainAgeText}).`);
    if (isOfficialSafe && !inBlacklist) findings.push('Dominio verificado en el registro oficial confiable.');

    return {
        normalizedUrl: parsed ? parsed.href : rawUrl,
        host,
        score,
        inBlacklist,
        hasHttps,
        sslValid,
        domainAgeText,
        isNewDomain,
        hasRedirects,
        isShortener,
        redirectHops,
        matchedKeywords,
        structureSuspicious,
        htmlSignature,
        htmlStatus,
        findings
    };
}

async function handleAnalyze(event) {
    event.preventDefault();
    const rawUrl = document.getElementById('url-input').value.trim();
    if (!rawUrl) return;

    const btn = document.getElementById('btn-analyze');
    const btnIcon = document.getElementById('btn-analyze-icon');
    const btnText = document.getElementById('btn-analyze-text');
    const progressWrap = document.getElementById('scan-progress-wrap');
    const stepLabel = document.getElementById('scan-step-label');
    const elapsedLive = document.getElementById('scan-elapsed-live');

    btn.disabled = true;
    btnIcon.className = 'fa-solid fa-spinner fa-spin text-xs';
    btnText.textContent = 'Escaneando...';
    progressWrap.classList.remove('hidden');

    const startTime = performance.now();
    const stages = [
        'Analizando estructura y señuelos locales...',
        'Verificando certificado SSL/TLS y Whois...',
        'Desambiguando acortadores y firmas HTML...',
        'Comparando contra Lista Negra Global...'
    ];

    for (let i = 0; i < stages.length; i++) {
        stepLabel.innerHTML = `<span class="scan-live-dot"></span> ${stages[i]}`;
        await new Promise(resolve => setTimeout(resolve, 95 + Math.random() * 45));
        elapsedLive.textContent = `${Math.round(performance.now() - startTime)} ms`;
    }

    const analysis = evaluateUrlHeuristics(rawUrl);
    const elapsed = Math.round(performance.now() - startTime);

    btn.disabled = false;
    btnIcon.className = 'fa-solid fa-magnifying-glass text-xs';
    btnText.textContent = 'Analizar URL';
    progressWrap.classList.add('hidden');

    appState.lastAnalyzedUrl = rawUrl;
    document.getElementById('stat-latency').innerHTML = `${elapsed} <span class="text-xs font-normal text-dim">ms</span>`;

    displayAnalysisResult(rawUrl, elapsed, analysis);
    updateExtensionSimulator(rawUrl, analysis.score, analysis);

    await addAuditLog('ANALISIS_URL', `URL analizada (${analysis.score}/100, ${elapsed}ms): ${rawUrl}`);
}

function displayAnalysisResult(rawUrl, elapsed, details) {
    const container = document.getElementById('result-container');
    const banner = document.getElementById('result-banner');
    const iconWrap = document.getElementById('result-icon-wrap');
    const icon = document.getElementById('result-icon');
    const badge = document.getElementById('result-badge');
    const title = document.getElementById('result-title');
    const desc = document.getElementById('result-desc');
    const advice = document.getElementById('result-advice');
    const scoreEl = document.getElementById('result-score');
    const timeEl = document.getElementById('result-time');
    const findingsEl = document.getElementById('result-findings');

    container.classList.remove('hidden', 'animate-result-reveal');
    void container.offsetWidth;
    container.classList.add('animate-result-reveal');

    timeEl.textContent = `${elapsed} ms`;
    scoreEl.textContent = `${details.score}/100`;

    if (details.score >= 70) {
        banner.className = 'sem-banner-danger rounded-2xl p-5 border flex flex-col sm:flex-row items-center gap-4 text-center sm:text-left transition-all';
        iconWrap.className = 'sem-icon-danger pulse-active w-14 h-14 rounded-full flex items-center justify-center text-2xl shrink-0';
        icon.className = 'fa-solid fa-skull-crossbones';
        badge.className = 'sem-pill-danger text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full';
        badge.textContent = 'Rojo: Phishing / Malicioso';
        title.textContent = '¡PELIGRO! No abras este enlace.';
        desc.textContent = 'Detectamos señales de suplantación diseñadas para robar tus claves o dinero.';
        advice.textContent = 'Recomendación: Cierra el mensaje, no ingreses contraseñas ni códigos SMS.';
        scoreEl.className = 'text-xl font-bold sem-text-danger';
    } else if (details.score >= 30) {
        banner.className = 'sem-banner-warn rounded-2xl p-5 border flex flex-col sm:flex-row items-center gap-4 text-center sm:text-left transition-all';
        iconWrap.className = 'sem-icon-warn w-14 h-14 rounded-full flex items-center justify-center text-2xl shrink-0';
        icon.className = 'fa-solid fa-triangle-exclamation';
        badge.className = 'sem-pill-warn text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full';
        badge.textContent = 'Ámbar: Sospechoso / En revisión';
        title.textContent = 'PRECAUCIÓN. Enlace no confiable.';
        desc.textContent = 'Usa acortadores ocultos, dominio reciente o palabras de engaño frecuentes.';
        advice.textContent = 'Recomendación: Verifica directamente en la app oficial de tu banco o institución.';
        scoreEl.className = 'text-xl font-bold sem-text-warn';
    } else {
        banner.className = 'sem-banner-safe rounded-2xl p-5 border flex flex-col sm:flex-row items-center gap-4 text-center sm:text-left transition-all';
        iconWrap.className = 'sem-icon-safe w-14 h-14 rounded-full flex items-center justify-center text-2xl shrink-0';
        icon.className = 'fa-solid fa-circle-check';
        badge.className = 'sem-pill-safe text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full';
        badge.textContent = 'Verde: Sitio Seguro';
        title.textContent = 'Enlace aparentemente seguro.';
        desc.textContent = 'Tiene certificado válido y no registra reportes maliciosos en la red.';
        advice.textContent = 'Recomendación: Aún así, confirma que el nombre del sitio esté bien escrito.';
        scoreEl.className = 'text-xl font-bold sem-text-safe';
    }

    const htmlColor =
        details.htmlStatus === 'danger'
            ? 'sem-text-danger'
            : details.htmlStatus === 'warn'
                ? 'sem-text-warn'
                : 'sem-text-safe';

    document.getElementById('result-checks').innerHTML = `
        <div class="surface-subtle rounded-xl p-2.5 text-center">
            <p class="text-[10px] text-dim">Estructura / Señuelo</p>
            <p class="text-xs font-semibold mt-0.5 ${details.structureSuspicious ? 'sem-text-danger' : 'sem-text-safe'}">
                ${details.structureSuspicious ? `${details.matchedKeywords.length || 1} alerta(s)` : 'Limpia'}
            </p>
        </div>
        <div class="surface-subtle rounded-xl p-2.5 text-center">
            <p class="text-[10px] text-dim">Certificado SSL/TLS</p>
            <p class="text-xs font-semibold mt-0.5 ${details.sslValid ? 'sem-text-safe' : (details.hasHttps ? 'sem-text-warn' : 'sem-text-danger')}">
                ${details.sslValid ? 'Válido (HTTPS)' : (details.hasHttps ? 'No confiable' : 'Sin SSL (HTTP)')}
            </p>
        </div>
        <div class="surface-subtle rounded-xl p-2.5 text-center">
            <p class="text-[10px] text-dim">Edad Dominio (Whois)</p>
            <p class="text-xs font-semibold mt-0.5 ${details.isNewDomain ? 'sem-text-warn' : 'text-heading'}">
                ${escapeHTML(details.domainAgeText)}
            </p>
        </div>
        <div class="surface-subtle rounded-xl p-2.5 text-center">
            <p class="text-[10px] text-dim">Acortadores / Saltos</p>
            <p class="text-xs font-semibold mt-0.5 ${details.hasRedirects ? 'sem-text-warn' : 'text-heading'}">
                ${details.hasRedirects ? `Detectado (${details.redirectHops} saltos)` : 'Enlace directo'}
            </p>
        </div>
        <div class="surface-subtle rounded-xl p-2.5 text-center">
            <p class="text-[10px] text-dim">Firmas HTML / Visual</p>
            <p class="text-xs font-semibold mt-0.5 ${htmlColor}">
                ${escapeHTML(details.htmlSignature)}
            </p>
        </div>
        <div class="surface-subtle rounded-xl p-2.5 text-center">
            <p class="text-[10px] text-dim">Lista Negra Global</p>
            <p class="text-xs font-semibold mt-0.5 ${details.inBlacklist ? 'sem-text-danger' : 'sem-text-safe'}">
                ${details.inBlacklist ? 'Bloqueado' : 'Sin coincidencias'}
            </p>
        </div>
    `;

    if (details.findings.length > 0) {
        findingsEl.classList.remove('hidden');
        findingsEl.innerHTML = `
            <p class="font-semibold text-heading mb-1">Observaciones del análisis (<span class="font-mono">${escapeHTML(rawUrl)}</span>):</p>
            <ul class="list-disc pl-4 space-y-0.5 text-sub">
                ${details.findings.map(f => `<li>${escapeHTML(f)}</li>`).join('')}
            </ul>
        `;
    } else {
        findingsEl.classList.add('hidden');
    }
}

// ============================================================================
// 7. SIMULADOR INTERACTIVO DE EXTENSIÓN MANIFEST V3
// ============================================================================

function updateExtensionSimulator(url, score, details = null) {
    document.getElementById('ext-url-bar').textContent = url;

    const dot = document.getElementById('ext-dot');
    const iconWrap = document.getElementById('ext-status-icon');
    const title = document.getElementById('ext-status-title');
    const sub = document.getElementById('ext-status-sub');
    const ruleMode = document.getElementById('ext-rule-mode');
    const overlayBox = document.getElementById('ext-overlay-box');

    if (score >= 70) {
        dot.className = 'w-2.5 h-2.5 rounded-full sem-dot-danger transition-colors';
        iconWrap.className = 'sem-icon-danger w-11 h-11 mx-auto rounded-full flex items-center justify-center text-lg mb-2.5 transition-colors';
        iconWrap.innerHTML = '<i class="fa-solid fa-ban"></i>';
        title.textContent = '¡Acceso Bloqueado!';
        sub.textContent = details?.inBlacklist
            ? 'Dominio bloqueado en la Lista Negra Global.'
            : 'Phishing detectado por heurística en tiempo real.';
        ruleMode.textContent = 'declarativeNetRequest: BLOCK';
        overlayBox.className = 'sem-badge-danger rounded-lg p-2.5 text-xs font-medium';
        overlayBox.textContent = 'Pantalla roja preventiva activada: se impidió la carga del formulario fraudulento.';
    } else if (score >= 30) {
        dot.className = 'w-2.5 h-2.5 rounded-full sem-dot-warn transition-colors';
        iconWrap.className = 'sem-icon-warn w-11 h-11 mx-auto rounded-full flex items-center justify-center text-lg mb-2.5 transition-colors';
        iconWrap.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i>';
        title.textContent = 'Navegue con Precaución';
        sub.textContent = 'Sitio sospechoso o acortado bajo observación.';
        ruleMode.textContent = 'declarativeNetRequest: WARN';
        overlayBox.className = 'sem-badge-warn rounded-lg p-2.5 text-xs font-medium';
        overlayBox.textContent = 'Banner superior ámbar insertado: advierte al usuario antes de enviar datos.';
    } else {
        dot.className = 'w-2.5 h-2.5 rounded-full sem-dot-safe transition-colors';
        iconWrap.className = 'sem-icon-safe w-11 h-11 mx-auto rounded-full flex items-center justify-center text-lg mb-2.5 transition-colors';
        iconWrap.innerHTML = '<i class="fa-solid fa-circle-check"></i>';
        title.textContent = 'Sitio Verificado y Seguro';
        sub.textContent = 'Sin reportes de phishing en la red AlertaSafe EC.';
        ruleMode.textContent = 'declarativeNetRequest: ALLOW';
        overlayBox.className = 'sem-badge-safe rounded-lg p-2.5 text-xs font-medium';
        overlayBox.textContent = 'Navegación protegida sin bloqueos activos.';
    }
}

function toggleExtOverlayPreview() {
    const overlay = document.getElementById('ext-page-overlay');
    if (overlay) {
        overlay.classList.toggle('hidden');
    }
}

// ============================================================================
// 8. MÓDULO DE REPORTE MULTI-CANAL Y CAPTURAS DE PANTALLA
// ============================================================================

function previewScreenshot(event) {
    const file = event.target.files?.[0];
    if (!file) return;

    if (!file.type.startsWith('image/')) {
        showToast('Por favor selecciona un archivo de imagen válido.', 'warning');
        clearScreenshot();
        return;
    }

    const reader = new FileReader();
    reader.onload = function (e) {
        const result = String(e.target?.result || '');
        appState.currentScreenshotData = result;

        document.getElementById('screenshot-preview').src = result;
        document.getElementById('screenshot-file-info').textContent = `${file.name} (${Math.max(1, Math.round(file.size / 1024))} KB)`;
        document.getElementById('screenshot-preview-wrap').classList.remove('hidden');
        document.getElementById('btn-clear-shot').classList.remove('hidden');
    };
    reader.readAsDataURL(file);
}

function clearScreenshot() {
    appState.currentScreenshotData = '';
    const input = document.getElementById('report-screenshot');
    if (input) input.value = '';
    document.getElementById('screenshot-preview').src = '';
    document.getElementById('screenshot-preview-wrap').classList.add('hidden');
    document.getElementById('btn-clear-shot').classList.add('hidden');
}

function openScreenshotModal(reportId) {
    const report = appState.reports.find(r => r.id === reportId);
    if (!report || !report.screenshot) return;

    document.getElementById('modal-shot-img').src = report.screenshot;
    document.getElementById('modal-shot-subtitle').textContent = `${report.id} • ${report.url}`;
    const modal = document.getElementById('modal-screenshot');
    modal.classList.remove('hidden');
    modal.classList.add('flex');
}

function closeScreenshotModal() {
    const modal = document.getElementById('modal-screenshot');
    modal.classList.add('hidden');
    modal.classList.remove('flex');
}

async function handleReportSubmit(event) {
    event.preventDefault();
    const url = document.getElementById('report-url').value.trim();
    const channel = document.getElementById('report-channel').value;
    const context = document.getElementById('report-context').value.trim();

    if (!url || !context) return;

    const heuristic = evaluateUrlHeuristics(url);
    const newId = `REP-${104 + appState.reports.length}`;

    appState.reports.unshift({
        id: newId,
        url,
        channel,
        context,
        riskScore: Math.max(40, heuristic.score),
        status: 'En Revisión',
        screenshot: appState.currentScreenshotData
    });

    document.getElementById('report-form').reset();
    clearScreenshot();

    renderModerationTable();
    renderCommunityFeed();
    updateStats();

    await addAuditLog(
        'REPORTE_COMUNITARIO',
        `Nuevo reporte ${newId} vía ${channel} (En Revisión): ${url}`
    );
    showToast(`Reporte <strong>${newId}</strong> enviado al panel de moderación.`, 'success');
}

function renderCommunityFeed() {
    const container = document.getElementById('community-feed');
    if (!container) return;

    container.innerHTML = appState.reports.slice(0, 6).map(r => {
        const badgeClass =
            r.status === 'Phishing Confirmado'
                ? 'sem-badge-danger'
                : (r.status === 'Sitio Seguro' || r.status === 'Falso Positivo')
                    ? 'sem-badge-safe'
                    : 'sem-badge-warn';

        return `
            <div class="surface-subtle rounded-xl p-3">
                <div class="flex items-center justify-between gap-2 mb-1">
                    <span class="text-[10px] font-mono text-dim">${escapeHTML(r.id)} &bull; ${escapeHTML(r.channel)}</span>
                    <span class="text-[10px] font-medium px-2 py-0.5 rounded-full ${badgeClass}">${escapeHTML(r.status)}</span>
                </div>
                <p class="text-xs font-mono text-heading truncate">${escapeHTML(r.url)}</p>
                <p class="text-[11px] text-sub mt-1 line-clamp-1">"${escapeHTML(r.context)}"</p>
            </div>
        `;
    }).join('');
}

// ============================================================================
// 9. PANEL DE MODERACIÓN Y LISTA NEGRA GLOBAL
// ============================================================================

function setModStatusFilter(status) {
    appState.modStatusFilter = status;
    document.querySelectorAll('.mod-filter-btn').forEach(btn => {
        btn.classList.toggle('is-active', btn.dataset.filter === status);
    });
    renderModerationTable();
}

function renderModerationTable() {
    const tbody = document.getElementById('moderation-table-body');
    if (!tbody) return;

    const canModerate = appState.currentUser.role !== 'Usuario Reportador';
    const query = (document.getElementById('mod-search')?.value || '').toLowerCase().trim();

    const filtered = appState.reports.filter(r => {
        const matchesStatus =
            appState.modStatusFilter === 'ALL' ||
            (appState.modStatusFilter === 'Sitio Seguro'
                ? (r.status === 'Sitio Seguro' || r.status === 'Falso Positivo')
                : r.status === appState.modStatusFilter);

        const matchesQuery =
            !query ||
            r.url.toLowerCase().includes(query) ||
            r.channel.toLowerCase().includes(query) ||
            r.status.toLowerCase().includes(query) ||
            r.context.toLowerCase().includes(query) ||
            r.id.toLowerCase().includes(query);

        return matchesStatus && matchesQuery;
    });

    if (filtered.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="5" class="py-8 text-center text-xs text-dim">
                    No se encontraron reportes con los filtros actuales.
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = filtered.map(r => {
        let statusBadge = '';
        if (r.status === 'Phishing Confirmado') {
            statusBadge = `<span class="sem-badge-danger px-2.5 py-1 rounded-full text-[11px] font-medium">Phishing Confirmado</span>`;
        } else if (r.status === 'Sitio Seguro' || r.status === 'Falso Positivo') {
            statusBadge = `<span class="sem-badge-safe px-2.5 py-1 rounded-full text-[11px] font-medium">${escapeHTML(r.status)}</span>`;
        } else {
            statusBadge = `<span class="sem-badge-warn px-2.5 py-1 rounded-full text-[11px] font-medium">En Revisión</span>`;
        }

        const scoreClass = r.riskScore >= 70
            ? 'sem-text-danger'
            : r.riskScore >= 30
                ? 'sem-text-warn'
                : 'sem-text-safe';

        const screenshotBtn = r.screenshot
            ? `<button type="button" onclick="openScreenshotModal('${escapeHTML(r.id)}')" class="btn-chip mt-1 text-[11px] py-0.5 px-2">
                   <i class="fa-regular fa-image"></i> Ver captura
               </button>`
            : '';

        return `
            <tr>
                <td class="py-3.5 pr-4 align-top">
                    <p class="font-mono text-xs text-heading max-w-[230px] truncate" title="${escapeHTML(r.url)}">${escapeHTML(r.url)}</p>
                    <span class="text-[11px] text-dim">${escapeHTML(r.id)} &bull; ${escapeHTML(r.channel)}</span>
                </td>
                <td class="py-3.5 px-4 text-xs text-sub max-w-[250px] align-top">
                    <p class="line-clamp-2">${escapeHTML(r.context)}</p>
                    ${screenshotBtn}
                </td>
                <td class="py-3.5 px-4 align-top whitespace-nowrap">
                    <span class="font-mono text-xs font-semibold ${scoreClass}">${r.riskScore} pts</span>
                </td>
                <td class="py-3.5 px-4 align-top whitespace-nowrap">${statusBadge}</td>
                <td class="py-3.5 pl-4 text-right align-top whitespace-nowrap">
                    ${canModerate ? `
                        <div class="inline-flex flex-wrap justify-end gap-1.5">
                            <button type="button" onclick="classifyReport('${escapeHTML(r.id)}', 'Phishing Confirmado')" class="btn-classify-danger">
                                Phishing Confirmado
                            </button>
                            <button type="button" onclick="classifyReport('${escapeHTML(r.id)}', 'Sitio Seguro')" class="btn-classify-safe">
                                Sitio Seguro
                            </button>
                            <button type="button" onclick="classifyReport('${escapeHTML(r.id)}', 'Falso Positivo')" class="btn-classify-neutral">
                                Falso Positivo
                            </button>
                        </div>
                    ` : `<span class="text-[11px] text-dim italic">Requiere Analista / Admin (2FA)</span>`}
                </td>
            </tr>
        `;
    }).join('');
}

function renderBlacklistTags() {
    const container = document.getElementById('blacklist-tags');
    const pill = document.getElementById('blacklist-count-pill');
    if (!container || !pill) return;

    pill.textContent = `${appState.knownBlacklist.length} dominios`;
    container.innerHTML = appState.knownBlacklist.map(domain => `
        <span class="sem-badge-danger inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-lg">
            <i class="fa-solid fa-ban text-[10px]"></i> ${escapeHTML(domain)}
        </span>
    `).join('');
}

async function classifyReport(id, newStatus) {
    if (appState.currentUser.role === 'Usuario Reportador') {
        showToast('Se requiere rol Analista o Administrador con 2FA para clasificar reportes.', 'warning');
        return;
    }

    const report = appState.reports.find(r => r.id === id);
    if (!report) return;

    const previousStatus = report.status;
    report.status = newStatus;
    const host = extractHost(report.url);

    if (newStatus === 'Phishing Confirmado') {
        if (host && !appState.knownBlacklist.includes(host)) {
            appState.knownBlacklist.unshift(host);
        }
        appState.verifiedSafeDomains = appState.verifiedSafeDomains.filter(d => d !== host);
        report.riskScore = Math.max(report.riskScore, 95);

        if (previousStatus !== 'Phishing Confirmado') {
            appState.blockedCount++;
        }
        showToast(`<strong>${escapeHTML(id)}</strong> confirmado como Phishing. Lista negra global actualizada.`, 'error');
    } else {
        appState.knownBlacklist = appState.knownBlacklist.filter(d => d !== host);
        if (host && !appState.verifiedSafeDomains.includes(host)) {
            appState.verifiedSafeDomains.push(host);
        }
        report.riskScore = 10;
        showToast(`<strong>${escapeHTML(id)}</strong> clasificado como ${escapeHTML(newStatus)}.`, 'success');
    }

    if (appState.lastAnalyzedUrl && extractHost(appState.lastAnalyzedUrl) === host) {
        const refreshed = evaluateUrlHeuristics(appState.lastAnalyzedUrl);
        updateExtensionSimulator(appState.lastAnalyzedUrl, refreshed.score, refreshed);
    }

    renderModerationTable();
    renderBlacklistTags();
    renderCommunityFeed();
    updateStats();

    await addAuditLog(
        'CLASIFICACION_ANALISTA',
        `${id}: '${previousStatus}' -> '${newStatus}' (${report.url})`
    );
}

// ============================================================================
// 10. BITÁCORA INMUTABLE SHA-256 Y EXPORTACIÓN CSV
// ============================================================================

async function addAuditLog(action, detail) {
    const timestamp = new Date().toLocaleString('es-EC', { hour12: false });
    const id = `LOG-${String(appState.auditLogs.length + 1).padStart(4, '0')}`;
    const ip = `186.47.${Math.floor(Math.random() * 200) + 10}.${Math.floor(Math.random() * 200) + 10}`;
    const actor = `${appState.currentUser.email} (${appState.currentUser.role})`;
    const prevHash = appState.auditLogs.length > 0
        ? appState.auditLogs[appState.auditLogs.length - 1].hash
        : '0000000000000000';

    const payload = `${id}|${timestamp}|${ip}|${actor}|${action}|${detail}|${prevHash}`;
    const hash = await sha256(payload);

    appState.auditLogs.push({ id, timestamp, ip, actor, action, detail, prevHash, hash });

    renderAuditLogs();
    updateStats();
}

function renderAuditLogs() {
    const tbody = document.getElementById('audit-table-body');
    if (!tbody) return;

    tbody.innerHTML = [...appState.auditLogs].reverse().map(log => `
        <tr>
            <td class="py-3 pr-3 whitespace-nowrap align-top">
                <span class="text-heading font-semibold">${escapeHTML(log.id)}</span><br>
                <span class="text-dim text-[10px]">${escapeHTML(log.timestamp)}</span>
            </td>
            <td class="py-3 px-3 text-sub whitespace-nowrap align-top">${escapeHTML(log.ip)}</td>
            <td class="py-3 px-3 text-sub whitespace-nowrap align-top font-sans text-xs">${escapeHTML(log.actor)}</td>
            <td class="py-3 px-3 align-top">
                <span class="text-heading font-semibold">${escapeHTML(log.action)}</span><br>
                <span class="text-sub text-[11px] font-sans">${escapeHTML(log.detail)}</span>
            </td>
            <td class="py-3 pl-3 align-top">
                <div class="space-y-1">
                    <span class="surface-subtle text-heading px-2 py-0.5 rounded inline-block max-w-[190px] truncate" title="Hash SHA-256: ${escapeHTML(log.hash)}">
                        ${escapeHTML(log.hash)}
                    </span>
                    <div class="text-[10px] text-dim max-w-[190px] truncate" title="Prev: ${escapeHTML(log.prevHash)}">
                        prev: ${escapeHTML(log.prevHash)}
                    </div>
                </div>
            </td>
        </tr>
    `).join('');
}

async function verifyAuditIntegrity() {
    const banner = document.getElementById('audit-verify-banner');
    let valid = true;
    let failedId = null;

    for (let i = 0; i < appState.auditLogs.length; i++) {
        const log = appState.auditLogs[i];
        const expectedPrev = i > 0 ? appState.auditLogs[i - 1].hash : '0000000000000000';
        const payload = `${log.id}|${log.timestamp}|${log.ip}|${log.actor}|${log.action}|${log.detail}|${expectedPrev}`;
        const recalculated = await sha256(payload);

        if (log.prevHash !== expectedPrev || recalculated !== log.hash) {
            valid = false;
            failedId = log.id;
            break;
        }
    }

    if (banner) {
        banner.classList.remove('hidden');
        if (valid) {
            banner.className = 'sem-badge-safe mb-4 p-3.5 rounded-xl text-xs flex items-center justify-between gap-3';
            banner.innerHTML = `
                <div class="flex items-center gap-2 font-medium">
                    <i class="fa-solid fa-circle-check text-sm"></i>
                    <span>Integridad criptográfica SHA-256 verificada: ${appState.auditLogs.length} de ${appState.auditLogs.length} registros intactos.</span>
                </div>
                <span class="surface-inset font-mono text-[11px] px-2 py-0.5 rounded text-heading">CHAIN OK</span>
            `;
        } else {
            banner.className = 'sem-badge-danger mb-4 p-3.5 rounded-xl text-xs flex items-center justify-between gap-3';
            banner.innerHTML = `
                <div class="flex items-center gap-2 font-medium">
                    <i class="fa-solid fa-circle-exclamation text-sm"></i>
                    <span>¡Alteración detectada en la cadena de auditoría en el registro ${escapeHTML(failedId)}!</span>
                </div>
                <span class="surface-inset font-mono text-[11px] px-2 py-0.5 rounded text-heading">TAMPERED</span>
            `;
        }
    }

    if (valid) {
        showToast(`Integridad <strong>100% VERIFICADA</strong>: ${appState.auditLogs.length} registros SHA-256 intactos.`, 'success');
    } else {
        showToast(`¡ALERTA! Alteración detectada en ${escapeHTML(failedId)}.`, 'error');
    }
}

function csvEscape(val) {
    const str = String(val ?? '').replace(/"/g, '""');
    return `"${str}"`;
}

function exportAuditCSV() {
    const headers = ['ID', 'Fecha_Hora', 'IP_Origen', 'Usuario_Rol', 'Accion', 'Detalle', 'Prev_Hash', 'Hash_SHA256'];
    const rows = appState.auditLogs.map(l => [
        csvEscape(l.id),
        csvEscape(l.timestamp),
        csvEscape(l.ip),
        csvEscape(l.actor),
        csvEscape(l.action),
        csvEscape(l.detail),
        csvEscape(l.prevHash),
        csvEscape(l.hash)
    ]);

    const csvContent = '\uFEFF' + [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `bitacora_auditoria_alertasafe_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    showToast('Bitácora exportada correctamente en formato CSV.', 'info');
}

function updateStats() {
    const pending = appState.reports.filter(r => r.status === 'En Revisión').length;
    document.getElementById('stat-blocked').textContent = appState.blockedCount;
    document.getElementById('stat-pending').textContent = pending;
    document.getElementById('badge-pending').textContent = pending;
    document.getElementById('badge-pending-mob').textContent = pending;
    document.getElementById('stat-logs').textContent = appState.auditLogs.length;
}

// ============================================================================
// 11. INICIALIZACIÓN Y EVENTOS GLOBALES
// ============================================================================

window.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
        close2FAModal();
        closeAuthModal();
        closeScreenshotModal();
    }
});

window.addEventListener('DOMContentLoaded', async () => {
    applyTheme(getPreferredTheme(), false);

    if (window.matchMedia) {
        const media = window.matchMedia('(prefers-color-scheme: dark)');
        media.addEventListener('change', e => {
            try {
                if (!localStorage.getItem(THEME_STORAGE_KEY)) {
                    applyTheme(e.matches ? 'dark' : 'light', false);
                }
            } catch {
                // Ignora si localStorage no está disponible
            }
        });
    }

    startTotpClock();
    syncRoleUI();
    renderBlacklistTags();
    renderCommunityFeed();
    updateStats();

    await addAuditLog('INICIO_SISTEMA', 'Carga de lista negra regional y motor heurístico v2.3');
    await addAuditLog('CLASIFICACION_AUTO', 'REP-104 marcado como Phishing Confirmado (95/100)');
    await addAuditLog('REPORTE_RECIBIDO', 'REP-105 recibido vía WhatsApp (En Revisión)');
});
