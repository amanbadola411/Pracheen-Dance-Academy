/**
 * Pracheen Dance Academy - Main Script
 * Hardened against client-side tampering, XSS injection, and bot spam.
 */
'use strict';

(function () {
    // ---------------------------------------------------------
    // 1. FLOATING PARTICLES EFFECT
    // ---------------------------------------------------------
    function initParticles() {
        var count = 20;
        var container = document.getElementById('particles');
        if (!container) return;

        var fragment = document.createDocumentFragment();
        for (var i = 0; i < count; i++) {
            var p = document.createElement('div');
            p.className = 'particle';
            var size = Math.random() * 3 + 1;
            p.style.cssText =
                'width:' + size + 'px;' +
                'height:' + size + 'px;' +
                'left:' + (Math.random() * 100) + '%;' +
                'animation-duration:' + (Math.random() * 15 + 10) + 's;' +
                'animation-delay:' + (Math.random() * 10) + 's;';
            fragment.appendChild(p);
        }
        container.appendChild(fragment);
    }

    // ---------------------------------------------------------
    // 2. NAVBAR SCROLL & ACTIVE LINK OBSERVER
    // ---------------------------------------------------------
    function initNavigation() {
        var nav = document.getElementById('navbar');
        var sections = document.querySelectorAll('section[id]');
        var navLinks = document.querySelectorAll('.nav-links a');

        var isTicking = false;

        function onScroll() {
            if (!isTicking) {
                window.requestAnimationFrame(function () {
                    // Update scrolled class
                    if (nav) {
                        nav.classList.toggle('scrolled', window.scrollY > 50);
                    }

                    // Update active nav link
                    var scrollY = window.scrollY + 140;
                    var current = '';
                    sections.forEach(function (sec) {
                        if (scrollY >= sec.offsetTop) {
                            current = sec.getAttribute('id') || '';
                        }
                    });

                    navLinks.forEach(function (a) {
                        a.classList.remove('active');
                        if (a.getAttribute('href') === '#' + current) {
                            a.classList.add('active');
                        }
                    });

                    isTicking = false;
                });
                isTicking = true;
            }
        }

        window.addEventListener('scroll', onScroll, { passive: true });
        onScroll(); // initial state
    }

    // ---------------------------------------------------------
    // 3. SECURITY MONITOR & ANOMALY DETECTION
    // ---------------------------------------------------------
    var SecurityMonitor = (function () {
        var incidentLog = [];
        var consecutiveFastSubmits = 0;
        var MAX_LOGS = 50;

        // Signatures of common exploit and probe attempts
        var SUSPICIOUS_PATTERNS = [
            /<script[\s\S]*?>/i,
            /javascript\s*:/i,
            /data\s*:\s*text\/html/i,
            /on\w+\s*=/i,
            /(UNION\s+SELECT|SELECT\s+.*FROM|INSERT\s+INTO|DROP\s+TABLE|--\s*$)/i,
            /(\.\.\/|\.\.\\)/
        ];

        function logIncident(category, metadata) {
            var incident = {
                timestamp: new Date().toISOString(),
                category: category,
                metadata: metadata || {},
                path: window.location.pathname
            };
            incidentLog.push(incident);
            if (incidentLog.length > MAX_LOGS) incidentLog.shift();

            if (window.console && console.warn) {
                console.warn('[SecurityMonitor Alert]', category, metadata);
            }

            // Optional telemetry beacon to external monitoring endpoint (e.g. Sentry or custom API)
            if (window.__SECURITY_ALERT_URL__ && navigator.sendBeacon) {
                try {
                    navigator.sendBeacon(window.__SECURITY_ALERT_URL__, JSON.stringify(incident));
                } catch (err) {
                    // Fail silently to avoid breaking UX
                }
            }
            return incident;
        }

        function inspectValue(fieldName, value) {
            if (typeof value !== 'string') return false;
            for (var i = 0; i < SUSPICIOUS_PATTERNS.length; i++) {
                if (SUSPICIOUS_PATTERNS[i].test(value)) {
                    logIncident('MALICIOUS_PAYLOAD_DETECTED', {
                        field: fieldName,
                        length: value.length,
                        sample: value.substring(0, 32)
                    });
                    return true;
                }
            }
            return false;
        }

        function checkSubmitVelocity(deltaMs) {
            if (deltaMs < 1500) {
                consecutiveFastSubmits++;
                if (consecutiveFastSubmits >= 2) {
                    logIncident('RAPID_TRAFFIC_BURST', {
                        intervalMs: deltaMs,
                        streak: consecutiveFastSubmits
                    });
                    return true;
                }
            } else {
                consecutiveFastSubmits = 0;
            }
            return false;
        }

        return {
            logIncident: logIncident,
            inspectValue: inspectValue,
            checkSubmitVelocity: checkSubmitVelocity,
            getIncidentLog: function () { return incidentLog.slice(); }
        };
    })();

    /**
     * Sanitizes strings to prevent XSS payloads, control characters, or script tags
     */
    function sanitizeInput(str, maxLength) {
        if (typeof str !== 'string') return '';
        var limit = maxLength || 500;
        // Strip control characters and tags
        var cleaned = str
            .slice(0, limit)
            .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
            .replace(/[<>]/g, '')
            .trim();
        return cleaned;
    }

    function isValidEmail(email) {
        // RFC 5322 compliant simplified regex
        var re = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
        return re.test(email);
    }

    function isValidPhone(phone) {
        // Must contain between 7 and 15 digits; allows +, spaces, hyphens, and brackets
        var digits = phone.replace(/\D/g, '');
        return digits.length >= 7 && digits.length <= 15;
    }

    // ---------------------------------------------------------
    // 4. SECURE FORM HANDLING & SUBMISSION
    // ---------------------------------------------------------
    function initFormHandler() {
        var form = document.getElementById('enroll-form');
        var successBox = document.getElementById('form-success');
        var alertBox = document.getElementById('form-alert');
        var submitBtn = document.getElementById('submit-btn');
        var iframe = document.getElementById('gform-sink');

        if (!form) return;

        var lastSubmitTime = 0;
        var RATE_LIMIT_MS = 3000;
        var isSubmitting = false;

        function showError(message) {
            if (alertBox) {
                alertBox.textContent = message;
                alertBox.style.display = 'block';
                alertBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            }
        }

        function clearError() {
            if (alertBox) {
                alertBox.textContent = '';
                alertBox.style.display = 'none';
            }
            var fields = form.querySelectorAll('.field-error');
            fields.forEach(function (f) {
                f.classList.remove('field-error');
            });
        }

        function handleSuccess() {
            if (!isSubmitting) return;
            isSubmitting = false;
            form.style.display = 'none';
            if (successBox) {
                successBox.style.display = 'block';
                successBox.setAttribute('tabindex', '-1');
                successBox.focus();
            }
            form.reset();
        }

        // When the Google Form response is received in the hidden iframe
        if (iframe) {
            iframe.addEventListener('load', function () {
                if (isSubmitting) {
                    handleSuccess();
                }
            });
        }

        // Clear error styling on input change
        form.querySelectorAll('input, select, textarea').forEach(function (input) {
            input.addEventListener('input', function () {
                input.classList.remove('field-error');
                if (alertBox && form.querySelectorAll('.field-error').length === 0) {
                    alertBox.style.display = 'none';
                }
            });
        });

        form.addEventListener('submit', function (e) {
            clearError();

            var now = Date.now();
            var timeDiff = now - lastSubmitTime;

            // Anomaly Detection: Detect rapid flooding burst
            if (SecurityMonitor.checkSubmitVelocity(timeDiff)) {
                e.preventDefault();
                showError('Unusual traffic detected. Please wait a moment before trying again.');
                return;
            }

            if (timeDiff < RATE_LIMIT_MS) {
                e.preventDefault();
                showError('Please wait a few seconds before trying again.');
                return;
            }

            // Honeypot anti-bot check: quietly emulate success for bots
            var honeypot = document.getElementById('form_hp');
            if (honeypot && honeypot.value.trim().length > 0) {
                e.preventDefault();
                SecurityMonitor.logIncident('HONEYPOT_BOT_INTERCEPTION', { val: honeypot.value });
                isSubmitting = true;
                handleSuccess();
                return;
            }

            // Fetch input elements securely by ID
            var nameEl = document.getElementById('student-name');
            var phoneEl = document.getElementById('student-phone');
            var emailEl = document.getElementById('student-email');
            var styleEl = document.getElementById('dance-style');
            var msgEl = document.getElementById('student-message');

            // Anomaly Detection: inspect fields for payload injection probes
            if (nameEl) SecurityMonitor.inspectValue('name', nameEl.value);
            if (emailEl) SecurityMonitor.inspectValue('email', emailEl.value);
            if (msgEl) SecurityMonitor.inspectValue('message', msgEl.value);

            var name = sanitizeInput(nameEl ? nameEl.value : '', 100);
            var phone = sanitizeInput(phoneEl ? phoneEl.value : '', 25);
            var email = sanitizeInput(emailEl ? emailEl.value : '', 100);
            var style = sanitizeInput(styleEl ? styleEl.value : '', 50);

            // Validation checks
            if (!name || name.length < 2) {
                e.preventDefault();
                if (nameEl) nameEl.classList.add('field-error');
                showError('Please enter a valid full name (minimum 2 characters).');
                return;
            }

            if (!phone || !isValidPhone(phone)) {
                e.preventDefault();
                if (phoneEl) phoneEl.classList.add('field-error');
                showError('Please enter a valid phone number (e.g. +91 98765 43210).');
                return;
            }

            if (!email || !isValidEmail(email)) {
                e.preventDefault();
                if (emailEl) emailEl.classList.add('field-error');
                showError('Please enter a valid email address.');
                return;
            }

            if (!style) {
                e.preventDefault();
                if (styleEl) styleEl.classList.add('field-error');
                showError('Please select a dance style.');
                return;
            }

            // Validation passed: allow native POST to hidden iframe
            lastSubmitTime = now;
            isSubmitting = true;

            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = 'Submitting enquiry...';
            }

            // Safety fallback timer for cross-origin iframe load events
            setTimeout(function () {
                if (isSubmitting) {
                    handleSuccess();
                }
            }, 1200);
        });
    }

    // ---------------------------------------------------------
    // ---------------------------------------------------------
    // 5. EXTERNAL LINK SECURITY AUDIT
    // ---------------------------------------------------------
    function hardenExternalLinks() {
        var externalLinks = document.querySelectorAll('a[target="_blank"]');
        externalLinks.forEach(function (link) {
            var rel = link.getAttribute('rel') || '';
            if (!rel.includes('noopener')) rel += ' noopener';
            if (!rel.includes('noreferrer')) rel += ' noreferrer';
            link.setAttribute('rel', rel.trim());
        });
    }

    // ---------------------------------------------------------
    // 6. AI REQUEST RATE LIMITER & BOT DEFENSE UTILITIES
    // ---------------------------------------------------------
    /**
     * Sliding-Window Rate Limiter for AI generation or expensive API actions.
     * Persists request timestamps across page reloads via sessionStorage.
     */
    var AIRateLimiter = (function () {
        var PREFIX = 'pr_rate_';

        function getTimestamps(key) {
            try {
                var raw = window.sessionStorage ? window.sessionStorage.getItem(key) : null;
                return raw ? JSON.parse(raw) : [];
            } catch (e) {
                return [];
            }
        }

        function saveTimestamps(key, list) {
            try {
                if (window.sessionStorage) {
                    window.sessionStorage.setItem(key, JSON.stringify(list));
                }
            } catch (e) {
                // Ignore storage limits or private mode restrictions
            }
        }

        /**
         * Checks and reserves an AI request token.
         * @param {string} action - Identifier (e.g., 'ai_generate', 'dance_bot')
         * @param {number} maxCalls - Max calls permitted per window (default 5)
         * @param {number} windowMs - Time window in milliseconds (default 60,000ms / 1 min)
         * @returns {{ allowed: boolean, remaining: number, retryAfterSec: number }}
         */
        function checkLimit(action, maxCalls, windowMs) {
            var actionKey = PREFIX + (action || 'ai_generate');
            var max = maxCalls || 5;
            var windowSize = windowMs || 60000;
            var now = Date.now();

            var timestamps = getTimestamps(actionKey).filter(function (t) {
                return (now - t) < windowSize;
            });

            if (timestamps.length >= max) {
                var oldest = timestamps[0];
                var waitMs = windowSize - (now - oldest);
                var retrySec = Math.ceil(Math.max(1000, waitMs) / 1000);

                SecurityMonitor.logIncident('AI_RATE_LIMIT_EXCEEDED', {
                    action: action,
                    attempts: timestamps.length,
                    retryAfterSec: retrySec
                });

                return {
                    allowed: false,
                    remaining: 0,
                    retryAfterSec: retrySec
                };
            }

            timestamps.push(now);
            saveTimestamps(actionKey, timestamps);

            return {
                allowed: true,
                remaining: max - timestamps.length,
                retryAfterSec: 0
            };
        }

        return {
            checkLimit: checkLimit
        };
    })();

    /**
     * Automated Bot & Headless Browser Scraper Detector
     */
    var BotDefense = (function () {
        function isAutomatedEnvironment() {
            try {
                // 1. Standard automation driver flag (Selenium, Puppeteer, Playwright)
                if (navigator.webdriver) return true;

                // 2. Headless automation global objects
                if (
                    window.__nightmare ||
                    window.callPhantom ||
                    window._phantom ||
                    window.__selenium_evaluate ||
                    window.__webdriver_evaluate ||
                    window.__driver_evaluate
                ) {
                    return true;
                }

                // 3. Headless Chrome User-Agent detection without window.chrome
                if (!window.chrome && /HeadlessChrome/.test(navigator.userAgent)) {
                    return true;
                }
            } catch (e) {
                return false;
            }
            return false;
        }

        // Proactive security check on load
        if (isAutomatedEnvironment()) {
            SecurityMonitor.logIncident('AUTOMATED_HEADLESS_SCRAPER_DETECTED', {
                webdriver: !!navigator.webdriver,
                userAgent: navigator.userAgent
            });
        }

        return {
            isAutomated: isAutomatedEnvironment
        };
    })();

    // Export security controllers globally for site scripts and AI integrations
    window.AIRateLimiter = AIRateLimiter;
    window.BotDefense = BotDefense;
    window.SecurityMonitor = SecurityMonitor;

    // Initialize on DOM ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            initParticles();
            initNavigation();
            initFormHandler();
            hardenExternalLinks();
        });
    } else {
        initParticles();
        initNavigation();
        initFormHandler();
        hardenExternalLinks();
    }
})();
