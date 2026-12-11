/**
 * SQLi SEC LAB — Modern Studio Engine
 * AJAX Execution · Dynamic Diff · Evasive Mascot · Chatbot Drawer · DB Reset · Live Filter
 * 100% Vanilla JS — Zero CDN
 */

'use strict';

const studio = {
    scenarioId: '',
    mode:       'vulnerable',
    busy:       false,
};

document.addEventListener('DOMContentLoaded', () => {
    studio.scenarioId = document.getElementById('active_scenario_id')?.value || 'numeric';
    studio.mode       = document.getElementById('active_mode')?.value        || 'vulnerable';

    initCategoryFilters();
    initModeToggle();
    initTabSwitcher();
    initSubtabViews();
    initPayloadCards();
    initExecutionEngine();
    initCopyButtons();
    initTeachingQuiz();
    initBlindBruteForce();
    initChatDrawer();
    initResetModal();
    initCyberMascot();
});

/* ─────────────────────────────────────────────────────────────────────────────
   1. FILTRES D'ACCUEIL & RECHERCHE
   ───────────────────────────────────────────────────────────────────────────── */
function initCategoryFilters() {
    const filterBtns = document.querySelectorAll('.filter-btn');
    const searchInput = document.getElementById('scenarioSearchInput');
    const cards = document.querySelectorAll('.scenario-light-card');

    function applyFilter() {
        const activeBtn = document.querySelector('.filter-btn.active');
        const selectedPart = activeBtn ? activeBtn.getAttribute('data-part') : 'all';
        const query = (searchInput ? searchInput.value : '').toLowerCase().trim();

        cards.forEach(card => {
            const cardPart = card.getAttribute('data-part');
            const cardText = card.textContent.toLowerCase();

            const matchesPart = (selectedPart === 'all' || cardPart === selectedPart);
            const matchesQuery = (query === '' || cardText.includes(query));

            card.style.display = (matchesPart && matchesQuery) ? '' : 'none';
        });
    }

    // Expose selectPole globalement pour les cartes des 4 Pôles
    window.selectPole = function(partNum) {
        filterBtns.forEach(b => {
            if (b.getAttribute('data-part') === String(partNum)) {
                b.classList.add('active');
            } else {
                b.classList.remove('active');
            }
        });
        applyFilter();
        const target = document.getElementById('scenariosGrid') || document.querySelector('.filter-toolbar');
        if (target) {
            target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
    };

    filterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            filterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            applyFilter();
        });
    });

    if (searchInput) {
        searchInput.addEventListener('input', applyFilter);
    }
}

// Fonction globale de remplissage rapide des payloads (chips de test)
window.fillPayload = function(data) {
    const form = document.getElementById('scenarioForm') || document.getElementById('workbench_form');
    if (!form) return;
    for (const [key, val] of Object.entries(data)) {
        const input = form.querySelector(`[name="${key}"]`);
        if (input) {
            input.value = val;
            input.style.borderColor = '#0284c7';
            input.style.boxShadow = '0 0 0 3px rgba(2, 132, 199, 0.25)';
            setTimeout(() => {
                input.style.borderColor = '';
                input.style.boxShadow = '';
            }, 600);
        }
    }
    // Auto-soumission du formulaire pour exécution immédiate
    form.submit();
};

/* ─────────────────────────────────────────────────────────────────────────────
   2. BASCULE DU MODE (VULNÉRABLE / CORRIGÉ) EN AJAX
   ───────────────────────────────────────────────────────────────────────────── */
function initModeToggle() {
    const btns = document.querySelectorAll('.mode-toggle-segmented .segmented-btn, .mode-toggle-group .mode-btn');
    const modeInput = document.getElementById('active_mode');

    btns.forEach(btn => {
        btn.addEventListener('click', (e) => {
            const newMode = btn.getAttribute('data-mode') || (btn.classList.contains('active-sec') ? 'vulnerable' : 'corrected');
            if (newMode === studio.mode) return;

            studio.mode = newMode;
            if (modeInput) modeInput.value = newMode;

            btns.forEach(b => {
                b.classList.remove('active', 'active-vuln', 'active-sec');
            });
            btn.classList.add('active');
            if (newMode === 'corrected') btn.classList.add('active-sec');
            else btn.classList.add('active-vuln');

            // Mise à jour de l'URL sans rechargement
            const url = new URL(window.location.href);
            url.searchParams.set('mode', newMode);
            window.history.replaceState({}, '', url.toString());

            // Notification et ré-exécution
            showToast(
                newMode === 'corrected'
                    ? '🟢 Mode Corrigé activé — Protection Structurelle PDO'
                    : '🔴 Mode Vulnérable activé — Concaténation / Sans Filtre',
                newMode === 'corrected' ? 'success' : 'error'
            );

            triggerExecution();
        });
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   3. ONGLET DE NAVIGATION DU STUDIO (Studio / Théorie / Remédiation)
   ───────────────────────────────────────────────────────────────────────────── */
function initTabSwitcher() {
    const tabBtns = document.querySelectorAll('.studio-tab-btn');
    const tabPanes = document.querySelectorAll('.tab-pane-content');

    tabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const targetId = btn.getAttribute('data-tab');

            tabBtns.forEach(b => b.classList.remove('active'));
            tabPanes.forEach(p => p.classList.remove('active'));

            btn.classList.add('active');
            const targetPane = document.getElementById(targetId);
            if (targetPane) targetPane.classList.add('active');
        });
    });
}

function initSubtabViews() {
    const btns = document.querySelectorAll('.view-subtab-btn');
    const resultBox = document.getElementById('view_box_result');
    const codeBox = document.getElementById('view_box_code');

    btns.forEach(btn => {
        btn.addEventListener('click', () => {
            btns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');

            const view = btn.getAttribute('data-view');
            if (resultBox) resultBox.style.display = (view === 'result' ? 'block' : 'none');
            if (codeBox) codeBox.style.display = (view === 'code' ? 'block' : 'none');
        });
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   4. PAYLOADS INTERACTIFS — 1-CLIC REMPLISSAGE & EXÉCUTION
   ───────────────────────────────────────────────────────────────────────────── */
function initPayloadCards() {
    document.querySelectorAll('.payload-interactive-card').forEach(card => {
        card.addEventListener('click', () => {
            const raw = card.getAttribute('data-payload');
            if (!raw) return;

            try {
                const inputs = JSON.parse(raw);
                const form = document.getElementById('workbench_form');
                if (!form) return;

                for (const [key, val] of Object.entries(inputs)) {
                    const field = form.querySelector(`[name="${key}"]`);
                    if (!field) continue;
                    field.value = val;

                    field.style.borderColor = '#0284c7';
                    field.style.boxShadow = '0 0 0 3px rgba(2, 132, 199, 0.25)';
                    setTimeout(() => {
                        field.style.borderColor = '';
                        field.style.boxShadow = '';
                    }, 450);
                }

                // S'assurer d'être sur l'onglet Studio
                const studioTab = document.querySelector('[data-tab="pane-studio"]');
                if (studioTab && !studioTab.classList.contains('active')) {
                    studioTab.click();
                }

                triggerExecution();
            } catch (e) {
                console.error('[SQLi-LAB] Erreur parsing payload:', e);
            }
        });
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   5. MOTEUR D'EXÉCUTION LIVE (AJAX -> api_execute.php)
   ───────────────────────────────────────────────────────────────────────────── */
function initExecutionEngine() {
    const form = document.getElementById('workbench_form');
    if (!form) return;

    form.addEventListener('submit', (e) => {
        e.preventDefault();
        triggerExecution();
    });
}

function triggerExecution() {
    if (studio.busy) return;
    const form = document.getElementById('workbench_form');
    if (!form) return;

    const rawInputs = {};
    new FormData(form).forEach((val, key) => { rawInputs[key] = val; });

    studio.busy = true;
    const execBtn = document.getElementById('btn_run_execution');
    if (execBtn) {
        execBtn.disabled = true;
        execBtn.innerHTML = `<span>⏳</span> <span>Exécution…</span>`;
    }

    const qbox = document.getElementById('live_query_highlighted');
    if (qbox) qbox.style.opacity = '0.5';

    fetch('api_execute.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify({
            scenario_id: studio.scenarioId,
            mode: studio.mode,
            inputs: rawInputs
        })
    })
    .then(r => r.json())
    .then(data => renderResults(data))
    .catch(err => {
        console.error('[SQLi-LAB] Erreur exécution:', err);
        showToast('Erreur lors de l\'exécution du scénario.', 'error');
    })
    .finally(() => {
        studio.busy = false;
        if (execBtn) {
            execBtn.disabled = false;
            execBtn.innerHTML = `<span>▶</span> <span>Exécuter dans le Studio</span>`;
        }
        if (qbox) qbox.style.opacity = '1';
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   6. RENDU DYNAMIQUE DES RÉSULTATS D'EXÉCUTION
   ───────────────────────────────────────────────────────────────────────────── */
function renderResults(data) {
    // 1. Console de requête / code intercepté
    const qbox = document.getElementById('live_query_highlighted');
    if (qbox) {
        if (data.diff_analysis?.sql_highlighted) {
            qbox.innerHTML = data.diff_analysis.sql_highlighted;
        } else {
            qbox.textContent = data.sql || data.query || 'N/A';
        }
    }

    // 2. Verdict diff
    const verdict = document.getElementById('diff_verdict_badge');
    const chips = document.getElementById('diff_injected_chips');
    const expl = document.getElementById('diff_explanation_text');

    if (data.diff_analysis) {
        if (verdict) {
            verdict.textContent = data.diff_analysis.verdict || '';
            verdict.className = 'verdict-box ' + (data.diff_analysis.verdict_class || 'verdict-warn');
        }
        if (chips) {
            chips.innerHTML = '';
            const samples = data.diff_analysis.injected_samples || [];
            if (samples.length > 0) {
                samples.forEach(s => {
                    const span = document.createElement('span');
                    span.className = 'diff-mark injected';
                    span.textContent = s;
                    chips.appendChild(span);
                });
            } else {
                chips.innerHTML = `<span class="diff-mark secured">✓ Paramètre lié / Données protégées</span>`;
            }
        }
        if (expl) {
            expl.innerHTML = data.diff_analysis.what_changed || '';
        }
    }

    // 3. Télémétrie
    const statusPill = document.getElementById('tel_status_pill');
    const timingVal = document.getElementById('tel_timing_value');

    if (statusPill) {
        const s = data.http_status || 200;
        statusPill.textContent = 'HTTP ' + s;
        statusPill.className = 'tel-badge tel-status-' + s;
    }
    if (timingVal) {
        timingVal.textContent = (data.execution_time_ms || 0).toFixed(2) + ' ms';
    }

    // 4. Sortie résultat / JSON / Code
    const resultBox = document.getElementById('view_box_result');
    const codeBox = document.getElementById('view_box_code');

    if (resultBox) {
        if (data.error) {
            resultBox.innerHTML = `<div class="alert-box-light error" style="margin:0;">
                <strong>Erreur :</strong> ${escHtml(data.error)}
                ${data.extra_info ? '<br><small>' + escHtml(data.extra_info) + '</small>' : ''}
            </div>`;
        } else if (Array.isArray(data.result) && data.result.length > 0 && typeof data.result[0] === 'object') {
            // Rendu sous forme de table élégante
            const keys = Object.keys(data.result[0]);
            let html = '<div style="overflow-x:auto;"><table class="data-table-light"><thead><tr>';
            keys.forEach(k => { html += `<th>${escHtml(k)}</th>`; });
            html += '</tr></thead><tbody>';
            data.result.forEach(row => {
                html += '<tr>';
                keys.forEach(k => { html += `<td>${escHtml(row[k] ?? 'NULL')}</td>`; });
                html += '</tr>';
            });
            html += '</tbody></table></div>';
            if (data.extra_info) {
                html += `<div style="margin-top:10px;font-size:12px;color:var(--primary-blue);font-family:var(--font-mono);">💡 ${escHtml(data.extra_info)}</div>`;
            }
            resultBox.innerHTML = html;
        } else {
            let txt = JSON.stringify(data.result, null, 2) || 'Aucune donnée.';
            if (data.extra_info) txt += '\n\n/* ANALYSE : ' + data.extra_info + ' */';
            resultBox.innerHTML = `<pre class="console-content-code" style="background:#0f172a;border-radius:8px;">${escHtml(txt)}</pre>`;
        }
    }

    if (codeBox) {
        codeBox.textContent = data.php_code || '// Code source non disponible.';
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
   7. COPIE PRESSE-PAPIER
   ───────────────────────────────────────────────────────────────────────────── */
function initCopyButtons() {
    document.querySelectorAll('.btn-copy-light, .btn-mini-copy').forEach(btn => {
        btn.addEventListener('click', () => {
            const copyId = btn.getAttribute('data-copy-target');
            const target = btn.getAttribute('data-target');
            const el = copyId
                ? document.getElementById(copyId)
                : (target ? document.querySelector(target) : (document.getElementById('sqlCodeBlock') || document.getElementById('live_query_highlighted')));
            if (!el) return;

            const text = ('value' in el && typeof el.value === 'string') ? el.value : (el.innerText || el.textContent || '');
            navigator.clipboard.writeText(text).then(() => {
                const orig = btn.textContent;
                btn.textContent = '✓ Copié !';
                btn.style.color = '#10b981';
                setTimeout(() => {
                    btn.textContent = orig;
                    btn.style.color = '';
                }, 1500);
            });
        });
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   7B. MINI-QUIZ INTERACTIF DES PANNEAUX PÉDAGOGIQUES
   ───────────────────────────────────────────────────────────────────────────── */
function initTeachingQuiz() {
    document.querySelectorAll('.teach-quiz-box').forEach(box => {
        const correctIdx = parseInt(box.getAttribute('data-correct-index') || '0', 10);
        const options = box.querySelectorAll('.teach-quiz-opt');
        const feedback = box.querySelector('.teach-quiz-feedback');
        const explanation = feedback ? (feedback.getAttribute('data-explanation') || '') : '';

        options.forEach(opt => {
            opt.addEventListener('click', () => {
                const chosen = parseInt(opt.getAttribute('data-opt-index') || '-1', 10);
                options.forEach(b => b.classList.remove('is-correct', 'is-wrong'));

                const correctBtn = box.querySelector(`.teach-quiz-opt[data-opt-index="${correctIdx}"]`);
                if (chosen === correctIdx) {
                    opt.classList.add('is-correct');
                } else {
                    opt.classList.add('is-wrong');
                    correctBtn?.classList.add('is-correct');
                }

                if (feedback) {
                    feedback.hidden = false;
                    feedback.className = 'teach-quiz-feedback ' + (chosen === correctIdx ? 'fb-ok' : 'fb-ko');
                    feedback.textContent = (chosen === correctIdx ? '✅ Bonne réponse ! ' : '❌ Pas tout à fait. ') + explanation;
                }
            });
        });
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   7C. DÉMONSTRATEUR BOOLEAN BLIND BRUTE-FORCE (Scénario blind_boolean)
   ───────────────────────────────────────────────────────────────────────────── */
function initBlindBruteForce() {
    const startBtn = document.getElementById('btn_start_blind_bf');
    const stopBtn = document.getElementById('btn_stop_blind_bf');
    const targetSel = document.getElementById('bf_target_select');
    const slotsEl = document.getElementById('bf_extracted_slots');
    const reqEl = document.getElementById('bf_req_count');
    const hitEl = document.getElementById('bf_hit_count');
    const timeEl = document.getElementById('bf_elapsed');
    const liveSqlEl = document.getElementById('bf_live_payload');
    const logEl = document.getElementById('bf_log_list');

    if (!startBtn || !targetSel || !slotsEl) return;

    let abortFlag = false;

    stopBtn?.addEventListener('click', () => {
        abortFlag = true;
        stopBtn.disabled = true;
    });

    startBtn.addEventListener('click', async () => {
        abortFlag = false;
        startBtn.disabled = true;
        if (stopBtn) stopBtn.disabled = false;
        if (logEl) logEl.innerHTML = '';

        const target = targetSel.value;
        const charset = target === 'demo'
            ? '0123456789abcdefghijklmnopqrstuvwxyz'
            : (target === 'guest'
                ? 'abcdefghijklmnopqrstuvwxyz0123456789'
                : 'abcdefghijklmnopqrstuvwxyz_0123456789');

        const expr = target === 'database'
            ? 'DATABASE()'
            : `(SELECT password_plain FROM users WHERE username='${target}')`;

        const activeMode = document.getElementById('active_mode')?.value || 'vulnerable';
        const maxLen = 16;
        const foundChars = [];
        let reqCount = 0;
        let hitCount = 0;
        const t0 = performance.now();

        const renderSlots = (scanningChar = null, blockedMsg = null) => {
            slotsEl.innerHTML = '';
            foundChars.forEach(ch => {
                const sp = document.createElement('span');
                sp.className = 'bf-slot bf-slot-found';
                sp.textContent = ch;
                slotsEl.appendChild(sp);
            });
            if (blockedMsg) {
                const sp = document.createElement('span');
                sp.className = 'bf-slot bf-slot-blocked';
                sp.textContent = blockedMsg;
                slotsEl.appendChild(sp);
            } else if (scanningChar !== null) {
                const sp = document.createElement('span');
                sp.className = 'bf-slot bf-slot-scanning';
                sp.textContent = scanningChar;
                slotsEl.appendChild(sp);
            } else if (foundChars.length === 0) {
                const sp = document.createElement('span');
                sp.className = 'bf-slot bf-slot-idle';
                sp.textContent = '(aucun caractère extrait)';
                slotsEl.appendChild(sp);
            }
        };

        const appendLog = (text, cls = '') => {
            if (!logEl) return;
            const div = document.createElement('div');
            div.className = 'bf-log-item ' + cls;
            div.textContent = text;
            logEl.prepend(div);
        };

        try {
            for (let pos = 1; pos <= maxLen; pos++) {
                if (abortFlag) break;

                let matched = false;
                for (const ch of charset) {
                    if (abortFlag) break;

                    const payload = `1 AND SUBSTRING(${expr},${pos},1)='${ch}'`;
                    reqCount++;
                    if (reqEl) reqEl.textContent = String(reqCount);
                    if (timeEl) timeEl.textContent = Math.round(performance.now() - t0) + ' ms';
                    if (liveSqlEl) liveSqlEl.textContent = `Payload testé : ${payload}`;
                    renderSlots(ch);

                    const resp = await fetch('api_execute.php', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            scenario_id: 'blind_boolean',
                            mode: activeMode,
                            skip_teaching: true,
                            inputs: { id: payload }
                        })
                    });
                    const data = await resp.json();
                    const status = Number(data.http_status || 200);

                    if (status === 400) {
                        renderSlots(null, '🛡️ Bloqué HTTP 400 (Validation entier + PDO)');
                        appendLog(`Pos #${pos} ('${ch}') → Rejeté HTTP 400 : ${data.error || 'Entrée bloquée avant SQL.'}`, 'is-blocked');
                        abortFlag = true;
                        break;
                    }

                    if (status === 200) {
                        hitCount++;
                        foundChars.push(ch);
                        if (hitEl) hitEl.textContent = String(hitCount);
                        appendLog(`Pos #${pos} → '${ch}' confirmé (HTTP 200 • ${data.execution_time_ms ?? 0} ms) → "${foundChars.join('')}"`, 'is-hit');
                        matched = true;
                        break;
                    }
                }

                if (!matched || abortFlag) {
                    break;
                }
            }
        } catch (err) {
            appendLog('Erreur réseau lors du brute-force.', 'is-blocked');
        } finally {
            if (timeEl) timeEl.textContent = Math.round(performance.now() - t0) + ' ms';
            if (foundChars.length > 0 && !slotsEl.querySelector('.bf-slot-blocked')) {
                renderSlots(null, null);
                const doneBadge = document.createElement('span');
                doneBadge.className = 'teach-tel-pill';
                doneBadge.innerHTML = `✅ Extrait : <strong>${escHtml(foundChars.join(''))}</strong>`;
                slotsEl.appendChild(doneBadge);
            }
            startBtn.disabled = false;
            if (stopBtn) stopBtn.disabled = true;
        }
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   8. CHATBOT ASSISTANT PÉDAGOGIQUE (Assistant IA)
   ───────────────────────────────────────────────────────────────────────────── */
function initChatDrawer() {
    const drawer    = document.getElementById('chat_drawer');
    const overlay   = document.getElementById('chat_drawer_overlay');
    const openBtn   = document.getElementById('btn_toggle_chat');
    const fabBtn    = document.getElementById('btn_floating_chat');
    const closeBtn  = document.getElementById('btn_close_drawer');
    const clearBtn  = document.getElementById('btn_clear_chat');
    const chatForm  = document.getElementById('chat_form');
    const chatInput = document.getElementById('chat_input');
    const chatStream= document.getElementById('chat_stream');

    if (!drawer) return;

    const initialWelcomeHtml = chatStream ? chatStream.innerHTML : '';

    const open  = () => {
        drawer.classList.add('active');
        overlay?.classList.add('active');
        fabBtn?.classList.add('is-hidden');
        setTimeout(() => chatInput?.focus(), 250);
    };
    const close = () => {
        drawer.classList.remove('active');
        overlay?.classList.remove('active');
        fabBtn?.classList.remove('is-hidden');
    };

    openBtn?.addEventListener('click', open);
    fabBtn?.addEventListener('click', open);
    closeBtn?.addEventListener('click', close);
    overlay?.addEventListener('click', close);
    clearBtn?.addEventListener('click', () => {
        if (chatStream) {
            chatStream.innerHTML = initialWelcomeHtml;
        }
    });
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && drawer.classList.contains('active')) close();
    });

    const send = (q) => {
        q = q.trim();
        if (!q) return;

        appendBubble('user', escHtml(q));
        if (chatInput) chatInput.value = '';

        const typId = appendTyping();

        fetch('api_chat.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ question: q, scenario_id: studio.scenarioId, mode: studio.mode })
        })
        .then(r => r.json())
        .then(data => {
            removeTyping(typId);
            appendBubble('assistant', renderMd(data.answer || 'Aucune réponse.'));
        })
        .catch(() => {
            removeTyping(typId);
            appendBubble('assistant', '⚠️ Erreur de communication avec l\'assistant.');
        });
    };

    chatForm?.addEventListener('submit', e => {
        e.preventDefault();
        send(chatInput?.value || '');
    });

    document.querySelectorAll('.quick-chip').forEach(chip => {
        chip.addEventListener('click', () => {
            send(chip.getAttribute('data-question') || chip.textContent);
        });
    });

    function appendBubble(who, html) {
        if (!chatStream) return;
        const div = document.createElement('div');
        div.className = `chat-bubble ${who}`;
        div.innerHTML = `<div class="bubble-avatar">${who === 'assistant' ? '🛡️' : '👤'}</div><div class="bubble-content">${html}</div>`;
        chatStream.appendChild(div);
        chatStream.scrollTop = chatStream.scrollHeight;
    }

    function appendTyping() {
        if (!chatStream) return null;
        const id  = 'typ_' + Date.now();
        const div = document.createElement('div');
        div.className = 'chat-bubble assistant';
        div.id = id;
        div.innerHTML = `<div class="bubble-avatar">🛡️</div><div class="bubble-content" style="color:#64748b;font-size:12px;">Analyse en cours…</div>`;
        chatStream.appendChild(div);
        chatStream.scrollTop = chatStream.scrollHeight;
        return id;
    }

    function removeTyping(id) {
        if (id) document.getElementById(id)?.remove();
    }

    function renderMd(raw) {
        let t = escHtml(raw);
        t = t.replace(/```[\w-]*?\n([\s\S]*?)```/g, `<pre style="background:#0f172a;color:#38bdf8;padding:10px 12px;border-radius:6px;overflow-x:auto;margin:6px 0;font-size:12px;">$1</pre>`);
        t = t.replace(/`([^`]+)`/g, `<code style="background:#e2e8f0;padding:2px 6px;border-radius:4px;color:#0284c7;font-family:var(--font-mono);font-size:12px;">$1</code>`);
        t = t.replace(/^### (.*$)/gim, `<h4 style="color:#0284c7;margin:8px 0 4px;font-size:13px;">$1</h4>`);
        t = t.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
        t = t.replace(/^\s*-\s+(.*$)/gim, `<li style="margin-left:16px;margin-top:2px;">$1</li>`);
        t = t.replace(/\n\n/g, '<br><br>').replace(/\n/g, '<br>');
        return t;
    }
}

/* ─────────────────────────────────────────────────────────────────────────────
   9. MODAL DE RÉINITIALISATION DE LA BDD
   ───────────────────────────────────────────────────────────────────────────── */
function initResetModal() {
    const backdrop = document.getElementById('reset_modal_backdrop');
    const openBtn = document.getElementById('btn_open_reset_modal');
    const cancelBtn = document.getElementById('btn_cancel_reset');
    const confirmBtn = document.getElementById('btn_confirm_reset');

    if (!backdrop) return;

    openBtn?.addEventListener('click', () => backdrop.classList.add('active'));
    cancelBtn?.addEventListener('click', () => backdrop.classList.remove('active'));
    backdrop.addEventListener('click', e => {
        if (e.target === backdrop) backdrop.classList.remove('active');
    });

    confirmBtn?.addEventListener('click', () => {
        confirmBtn.disabled = true;
        confirmBtn.textContent = '⏳ Réinitialisation…';

        fetch('?action=reset_database', { method: 'POST' })
            .then(r => r.json())
            .then(data => {
                backdrop.classList.remove('active');
                confirmBtn.disabled = false;
                confirmBtn.textContent = '🔄 Confirmer la Réinitialisation';
                showToast(data.message || '✓ Base réinitialisée avec succès !', 'success');
                setTimeout(() => triggerExecution(), 500);
            })
            .catch(() => {
                backdrop.classList.remove('active');
                confirmBtn.disabled = false;
                confirmBtn.textContent = '🔄 Confirmer la Réinitialisation';
                showToast('Erreur lors de la réinitialisation.', 'error');
            });
    });
}

/* ─────────────────────────────────────────────────────────────────────────────
   10. TOAST NOTIFICATIONS
   ───────────────────────────────────────────────────────────────────────────── */
function showToast(msg, type = 'success') {
    let shelf = document.querySelector('.toast-shelf');
    if (!shelf) {
        shelf = document.createElement('div');
        shelf.className = 'toast-shelf';
        document.body.appendChild(shelf);
    }
    const pill = document.createElement('div');
    pill.className = `toast-pill ${type}`;
    pill.innerHTML = `<span>${type === 'success' ? '✓' : '⚠'}</span><span>${msg}</span>`;
    shelf.appendChild(pill);
    setTimeout(() => {
        pill.style.transition = 'opacity 0.3s ease';
        pill.style.opacity = '0';
        setTimeout(() => pill.remove(), 320);
    }, 3200);
}

function escHtml(t) {
    const d = document.createElement('div');
    d.textContent = t;
    return d.innerHTML;
}

/* ─────────────────────────────────────────────────────────────────────────────
   11. MASCOTTE ANIMÉE ÉVASIVE (anime2.png)
   ───────────────────────────────────────────────────────────────────────────── */
function initCyberMascot() {
    const mascot = document.getElementById('cyberMascot');
    const bubbleText = document.getElementById('mascotMessageText');
    if (!mascot || !bubbleText) return;

    const currentScenario = mascot.getAttribute('data-scenario') || 'home';

    const quotes = [
        "Bienvenue sur le laboratoire SQLi & Web Security !",
        "20 scénarios couvrant les 4 grands pôles OWASP !",
        "1=1 est toujours VRAI : sépare le code de la donnée !",
        "Désactive le mode Debug en production (CWE-209) !",
        "Vérifie toujours l'intégrité SRI de tes scripts (CWE-353) !",
        "Utilise Argon2id avec sel pour protéger les mots de passe !",
        "Essaie de m'attraper si tu peux !"
    ];

    const dodgeQuotes = [
        "Raté ! Je suis chiffrée en AES-256 !",
        "Trop lent ! Je file plus vite qu'une requête SQL !",
        "Tu ne peux pas m'attraper, je suis protégée par WAF !",
        "Attrape plutôt les vulnérabilités du lab !",
        "Esquive réussie ! Toujours un coup d'avance !"
    ];

    let quoteIndex = 0;
    let posX = Math.min(window.innerWidth - 130, Math.max(340, window.innerWidth * 0.45));
    let posY = Math.min(window.innerHeight - 130, Math.max(120, window.innerHeight * 0.25));

    mascot.style.left = posX + 'px';
    mascot.style.top = posY + 'px';

    setInterval(() => {
        quoteIndex = (quoteIndex + 1) % quotes.length;
        setSpeech(quotes[quoteIndex]);
    }, 7000);

    function setSpeech(text) {
        bubbleText.style.opacity = '0';
        setTimeout(() => {
            bubbleText.innerText = text;
            bubbleText.style.opacity = '1';
        }, 200);
    }

    // Mouvement périodique doux
    setInterval(() => {
        const minX = window.innerWidth > 900 ? 340 : 40;
        const maxX = window.innerWidth - 120;
        const minY = 90;
        const maxY = window.innerHeight - 120;

        const targetX = minX + Math.random() * (maxX - minX);
        const targetY = minY + Math.random() * (maxY - minY);

        moveMascotTo(targetX, targetY);
    }, 5000);

    function moveMascotTo(x, y) {
        const deltaX = x - posX;
        const scaleX = deltaX > 0 ? 1 : -1;
        const rot = deltaX > 0 ? 6 : -6;

        mascot.style.transform = `scaleX(${scaleX}) rotate(${rot}deg)`;
        mascot.style.left = x + 'px';
        mascot.style.top = y + 'px';

        posX = x;
        posY = y;

        setTimeout(() => {
            mascot.style.transform = `scaleX(${scaleX}) rotate(0deg)`;
        }, 400);
    }

    // Esquive souris impossible à attraper (< 90px)
    document.addEventListener('mousemove', (e) => {
        const mouseX = e.clientX;
        const mouseY = e.clientY;

        const rect = mascot.getBoundingClientRect();
        const centerX = rect.left + rect.width / 2;
        const centerY = rect.top + rect.height / 2;

        const dist = Math.hypot(mouseX - centerX, mouseY - centerY);

        if (dist < 90) {
            const angle = Math.atan2(centerY - mouseY, centerX - mouseX);
            const escapeDistance = 160 + Math.random() * 80;

            let newX = posX + Math.cos(angle) * escapeDistance;
            let newY = posY + Math.sin(angle) * escapeDistance;

            const minX = window.innerWidth > 900 ? 340 : 40;
            const maxX = window.innerWidth - 130;
            const minY = 90;
            const maxY = window.innerHeight - 120;

            if (newX < minX) newX = minX + 60 + Math.random() * 80;
            if (newX > maxX) newX = maxX - (60 + Math.random() * 80);
            if (newY < minY) newY = minY + 60 + Math.random() * 80;
            if (newY > maxY) newY = maxY - (60 + Math.random() * 80);

            moveMascotTo(newX, newY);

            const randomDodge = dodgeQuotes[Math.floor(Math.random() * dodgeQuotes.length)];
            setSpeech(randomDodge);
        }
    });

    mascot.addEventListener('click', (e) => {
        e.preventDefault();
        setSpeech("Trop rapide ! Mais je file encore !");
        moveMascotTo(Math.random() * (window.innerWidth - 160) + 340, Math.random() * (window.innerHeight - 160) + 100);
    });
}
