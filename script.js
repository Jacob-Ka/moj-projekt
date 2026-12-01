let globalnyKatalog = [];
let globalnyProcentFloorPrice = 75; // domyślny procent Floor Price z konfiguracji użytkownika - wczytywany w wczytajKonfiguracje()
let aktualnyFiltr = 'wszystkie';
let chartInstance = null;
let aktualneSortowanie = { pole: null, kierunek: 1 };
let aktualnaStrona = 1;
const PRODUKTOW_NA_STRONE = 8;

// Waluta sklepu klienta (z ustawień sklepu) - używana wszędzie tam, gdzie produkt nie ma
// własnej, jawnie ustawionej waluty. Domyślnie USD (PLN tylko dla polskiego interfejsu).
let walutaSklepu = null;
const getSymbol = (waluta) => ({
    USD: '$', EUR: '€', GBP: '£', CHF: 'CHF', PLN: 'zł',
    JPY: '¥', CAD: 'C$', AUD: 'A$', SEK: 'kr', NOK: 'kr',
    DKK: 'kr', CZK: 'Kč', CNY: '¥', INR: '₹', BRL: 'R$', MXN: 'Mex$'
}[String(waluta || '').toUpperCase()] || '$');

// Zapis ceny zgodny ze zwyczajem waluty: $12.50, £12.50, €12.50 (symbol z przodu) albo 12.50 zł (symbol z tyłu).
const SYMBOLE_PREFIKS = ['$', '£', '€', 'C$', 'A$', 'R$', 'Mex$', '¥', '₹'];
function formatCena(kwota, symbol) {
    return SYMBOLE_PREFIKS.includes(symbol) ? `${symbol}${kwota}` : `${kwota} ${symbol}`;
}

function walutaDomyslna() {
    if (walutaSklepu && walutaSklepu !== 'AUTO') return walutaSklepu;
    return (window.aktualnyJezyk === 'pl') ? 'PLN' : 'USD';
}
// Symbol waluty produktu: waluta sklepu z ustawień ma pierwszeństwo nad starym,
// domyślnym PLN zapisanym w produkcie (dzięki temu w sklepie w USD/GBP nigdy nie widać "zł").
function symbolProduktu(p) {
    const w = p && p.waluta ? String(p.waluta).toUpperCase() : '';
    if (w && w !== 'PLN' && w !== 'AUTO') return getSymbol(w);
    return getSymbol(walutaDomyslna());
}

const apiFetch = async (url, options = {}) => {
    try {
        const res = await fetch(`/api${url}`, { credentials: 'include', ...options });
        const dane = await res.json().catch(() => null);
        if (!res.ok) {
            if (res.status === 401) { window.location.href = 'landing.html'; return null; }
            return dane || { success: false, error: tpAuto(`Błąd serwera (${res.status}).`) };
        }
        return dane;
    } catch (err) {
        console.error(`Błąd API (${url}):`, err);
        return null;
    }
};

document.addEventListener('DOMContentLoaded', () => {
    sprawdzSesje();
    obslugaPowrotuZeStripe();
});

async function sprawdzSesje() {
    try {
        const res = await fetch('/api/me', { credentials: 'include' });
        const dane = await res.json();

        if (!dane.zalogowany) {
            window.location.href = 'landing.html';
            return;
        }

        window.tokenyAI = dane.tokeny_ai;
        window.tokenyAILimit = dane.tokeny_ai_limit;
        window.limitProduktow = dane.limit_produktow;
        window.planUzytkownika = dane.plan;
        window.jestDemo = Boolean(dane.demo);

        const bar = document.getElementById('userBar');
        const text = document.getElementById('userBarText');
        const registerLink = document.getElementById('userBarRegisterLink');
        const tokenyEl = document.getElementById('userBarTokeny');
        const planEl = document.getElementById('userBarPlan');
        const btnPro = document.getElementById('btnAktywujPro');
        if (bar) bar.style.display = 'flex';
        if (dane.demo) {
            if (text) text.innerText = t('demo_banner');
            if (registerLink) registerLink.style.display = 'inline';
        } else {
            if (text) text.innerText = `${t('logged_in_as')} ${dane.email}`;
            if (registerLink) registerLink.style.display = 'none';
        }
        if (tokenyEl) {
            tokenyEl.innerText = `🎟️ ${t('ai_tokens_label')}: ${dane.tokeny_ai}/${dane.tokeny_ai_limit}`;
            tokenyEl.style.color = dane.tokeny_ai <= 5 ? '#f87171' : '#a5b4fc';
        }
        if (planEl) {
            planEl.innerText = dane.plan;
            planEl.style.background = dane.plan === 'PRO' ? '#059669' : (dane.plan === 'DEMO' ? '#475569' : '#334155');
            planEl.style.color = '#fff';
        }
        if (btnPro) btnPro.style.display = !dane.demo ? 'inline-block' : 'none';
        otworzOnboardingJesliPotrzebny(dane);
        ustawDomyslnyStanPanelu(dane);

        pobierzDane();
        wczytajKonfiguracje();
        pobierzPowiadomienia();
        if (!window._pollingPowiadomien) {
            window._pollingPowiadomien = setInterval(pobierzPowiadomienia, 60 * 1000);
        }
    } catch (e) {
        console.error('Błąd sprawdzania sesji:', e);
        window.location.href = 'landing.html';
    }
}

// ============== POWIADOMIENIA ==============
let panelPowiadomienOtwarty = false;

async function pobierzPowiadomienia() {
    const dane = await apiFetch('/powiadomienia');
    if (!Array.isArray(dane)) return;

    const licznik = document.getElementById('licznikPowiadomien');
    const nieprzeczytane = dane.filter(p => !p.przeczytane).length;
    if (licznik) {
        if (nieprzeczytane > 0) {
            licznik.style.display = 'inline-block';
            licznik.innerText = nieprzeczytane > 9 ? '9+' : String(nieprzeczytane);
        } else {
            licznik.style.display = 'none';
        }
    }

    const lista = document.getElementById('listaPowiadomien');
    if (!lista) return;
    if (dane.length === 0) {
        lista.innerHTML = `<div style="text-align:center; color:#64748b; padding:24px;">${tpAuto('Brak powiadomień.')}</div>`;
        return;
    }

    const ikonaTypu = (typ) => ({ floor_price: '⚠️', harmonogram: '⏰', niskie_tokeny: '🎟️', spadek_ceny: '📉', wzrost_ceny: '📈', ponizej_progu: '🛑', brak_towaru: '🚫', powrot_towaru: '✅', test: '📨' }[typ] || '🔔');

    lista.innerHTML = dane.map(p => `
        <div style="background:${p.przeczytane ? '#0f172a' : '#1e1b4b'}; border:1px solid ${p.przeczytane ? '#334155' : '#4338ca'}; border-radius:8px; padding:10px 12px;">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
                <div style="flex:1;">
                    <span style="font-size:13px;">${ikonaTypu(p.typ)} ${tpAuto(p.tresc)}</span>
                    <div style="font-size:11px; color:#64748b; margin-top:4px;">${p.data}</div>
                </div>
                ${!p.przeczytane ? `<button onclick="oznaczPowiadomienieJakoPrzeczytane(${p.id})" style="background:none; padding:0; font-size:11px; color:#818cf8; text-decoration:underline; white-space:nowrap;">OK</button>` : ''}
            </div>
        </div>
    `).join('');
}

function przelaczPowiadomienia() {
    panelPowiadomienOtwarty = !panelPowiadomienOtwarty;
    const panel = document.getElementById('panelPowiadomien');
    if (panel) panel.style.display = panelPowiadomienOtwarty ? 'flex' : 'none';
    if (panelPowiadomienOtwarty) pobierzPowiadomienia();
}

async function oznaczPowiadomienieJakoPrzeczytane(id) {
    await apiFetch(`/powiadomienia/${id}/przeczytane`, { method: 'POST' });
    pobierzPowiadomienia();
}

async function oznaczWszystkiePowiadomieniaJakoPrzeczytane() {
    await apiFetch('/powiadomienia/wszystkie-przeczytane', { method: 'POST' });
    pobierzPowiadomienia();
}

function aktualizujLicznikTokenow(pozostale) {
    window.tokenyAI = pozostale;
    const tokenyEl = document.getElementById('userBarTokeny');
    if (tokenyEl) {
        tokenyEl.innerText = `🎟️ ${t('ai_tokens_label')}: ${pozostale}/${window.tokenyAILimit || pozostale}`;
        tokenyEl.style.color = pozostale <= 5 ? '#f87171' : '#a5b4fc';
    }
}

async function wyloguj() {
    await fetch('/api/logout', { method: 'POST', credentials: 'include' });
    window.location.href = 'landing.html';
}

// ============== WCZYTANIE ZAPISANEJ KONFIGURACJI (naprawa: pola i status
// połączenia znikały po każdym odświeżeniu/zalogowaniu, mimo że konfiguracja
// była zapisana w bazie - endpoint /api/konfiguracja istniał, ale nikt go
// wcześniej nie wywoływał z front-endu). ==============
async function wczytajKonfiguracje() {
    const dane = await apiFetch('/konfiguracja');
    if (!dane) return;

    const setVal = (id, val) => { const el = document.getElementById(id); if (el && val !== undefined && val !== null && val !== '') el.value = val; };
    const platformaSelect = document.getElementById('platformaSklepu');
    if (platformaSelect) platformaSelect.value = dane.platforma || 'shopify';
    zmienPlatformeSklepu();
    if (dane.store_url || dane.platforma) wizKrok(dane.platforma === 'csv' ? 3 : 2);

    setVal('storeUrl', dane.store_url);
    setVal('consumerKey', dane.consumer_key);
    setVal('consumerSecret', dane.consumer_secret);
    if (dane.waluta) { setVal('currency', dane.waluta); walutaSklepu = String(dane.waluta).toUpperCase(); }
    if (dane.rynek) setVal('marketScope', dane.rynek);
    if (dane.floor_price_procent !== undefined && dane.floor_price_procent !== null) {
        globalnyProcentFloorPrice = dane.floor_price_procent;
        setVal('floorPriceGlobalny', dane.floor_price_procent);
    }
    if (dane.auto_reprice_time) setVal('autoRepriceTime', dane.auto_reprice_time);

    const dailyToggle = document.getElementById('dailyAutoSyncToggle');
    if (dailyToggle) dailyToggle.checked = !!dane.daily_auto_sync;

    const globalToggle = document.getElementById('globalAutoPricing');
    // Domyślnie WYŁĄCZONE dla nowego użytkownika (dane.global_auto_pricing
    // === undefined, bo jeszcze nigdy nic nie zapisał) - dopiero po
    // świadomym zapisaniu konfiguracji z zaznaczonym przełącznikiem
    // (wartość 1) faktycznie się włącza. Wcześniej było odwrotnie (domyślnie
    // WŁĄCZONE), co oznaczało, że harmonogram od razu, bez pytania,
    // realnie zmieniał ceny w prawdziwym sklepie nowego klienta - zbyt
    // ryzykowne pierwsze wrażenie, zanim ktoś zdąży zaufać sugestiom AI.
    if (globalToggle) globalToggle.checked = dane.global_auto_pricing === 1;

    // Ustawienia VAT - domyślnie "ceny zawierają VAT" zaznaczone (najczęstsza
    // praktyka B2C) dla nowego użytkownika, ale odzwierciedla realnie
    // zapisaną wartość, jeśli już istnieje (np. wykrytą automatycznie dla
    // WooCommerce, albo ustawioną ręcznie wcześniej).
    const vatToggle = document.getElementById('cenyZawierajaVat');
    if (vatToggle) vatToggle.checked = dane.ceny_zawieraja_vat !== 0;
    const stawkaVatInput = document.getElementById('stawkaVat');
    if (stawkaVatInput) stawkaVatInput.value = (dane.stawka_vat !== undefined && dane.stawka_vat !== null) ? dane.stawka_vat : '';

    const trybSelect = document.getElementById('trybCenowy');
    if (trybSelect) trybSelect.value = dane.tryb_cenowy || 'AI';
    const wartoscInput = document.getElementById('wartoscReguly');
    if (wartoscInput && dane.wartosc_reguly !== undefined && dane.wartosc_reguly !== null) wartoscInput.value = dane.wartosc_reguly;
    pokazUkryjWartoscReguly();

    const kluczeWymagane = (dane.platforma === 'shopify') ? dane.consumer_secret : (dane.consumer_key && dane.consumer_secret);
    if (dane.store_url && kluczeWymagane) {
        ustawStatusPolaczenia(true);
    }
}

// Dostosowuje widoczność/etykiety pól do wybranej platformy - Shopify używa
// jednego tokenu (trzymanego w polu consumerSecret, patrz komentarz w
// server.js), więc pole Consumer Key jest dla niej zbędne; tryb CSV nie
// wymaga żadnych z tych pól w ogóle.
function zmienPlatformeSklepu() {
    const platforma = document.getElementById('platformaSklepu')?.value || 'shopify';
    const pokaz = (id, v) => { const el = document.getElementById(id); if (el) el.style.display = v ? '' : 'none'; };
    const txt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
    const ph = (id, v) => { const el = document.getElementById(id); if (el) el.placeholder = v; };

    pokaz('grupaStoreUrl', platforma !== 'csv');
    pokaz('grupaConsumerKey', platforma === 'woocommerce');
    pokaz('grupaConsumerSecret', platforma !== 'csv');

    if (platforma === 'shopify') {
        txt('wizTytulPolaczenia', t('wiz_connect_shopify'));
        txt('lblStoreUrl', t('lbl_store_url')); ph('storeUrl', 'your-store.myshopify.com');
        txt('storeUrlHelp', t('shopify_url_help'));
        txt('lblConsumerSecret', t('lbl_admin_token')); ph('consumerSecret', 'shpat_...');
        txt('consumerSecretHelp', t('shopify_token_help'));
    } else if (platforma === 'woocommerce') {
        txt('wizTytulPolaczenia', t('wiz_connect_woo'));
        txt('lblStoreUrl', t('lbl_store_url')); ph('storeUrl', 'https://yourstore.com');
        txt('storeUrlHelp', t('woo_url_help'));
        txt('lblConsumerKey', t('lbl_consumer_key')); ph('consumerKey', 'ck_...');
        txt('consumerKeyHelp', t('woo_key_help'));
        txt('lblConsumerSecret', t('lbl_consumer_secret')); ph('consumerSecret', 'cs_...');
        txt('consumerSecretHelp', t('woo_secret_help'));
    }

    // Tooltip "(what does this mean?)" z 3-punktową instrukcją + lista kroków pod polami.
    const tip = document.getElementById('wizTooltip');
    const kroki = platforma === 'shopify' ? [t('shopify_step1'), t('shopify_step2'), t('shopify_step3')]
        : platforma === 'woocommerce' ? [t('woo_step1'), t('woo_step2'), t('woo_step3')] : [];
    if (tip) {
        tip.style.display = kroki.length ? '' : 'none';
        tip.setAttribute('data-tip', kroki.map((k, i) => (i + 1) + '. ' + k).join('\n'));
    }
    const lista = document.getElementById('wizHowTo');
    if (lista) lista.innerHTML = kroki.map(k => `<li>${k}</li>`).join('');

    document.querySelectorAll('.platform-tab').forEach(b => b.classList.toggle('active', b.dataset.platform === platforma));
    const wynik = document.getElementById('wizTestWynik');
    if (wynik) { wynik.textContent = ''; wynik.className = 'wizard-test-result'; }
    pokaz('btnTestConnection', platforma !== 'csv');
}

// ============== KREATOR POŁĄCZENIA SKLEPU (wizard) ==============
let wizAktualnyKrok = 1;
function wizKrok(n) {
    const platforma = document.getElementById('platformaSklepu')?.value || 'shopify';
    if (platforma === 'csv' && n === 2) n = 3; // CSV nie wymaga kluczy API
    wizAktualnyKrok = n;
    document.querySelectorAll('.wizard-panel').forEach(p => p.classList.toggle('active', Number(p.dataset.panel) === n));
    document.querySelectorAll('.wizard-step').forEach(st => {
        const k = Number(st.dataset.step);
        st.classList.toggle('active', k === n);
        st.classList.toggle('done', k < n);
    });
    const back = document.getElementById('wizBtnBack');
    const next = document.getElementById('wizBtnNext');
    if (back) back.style.visibility = n > 1 ? 'visible' : 'hidden';
    if (next) next.style.display = n < 3 ? '' : 'none';
}
function wizDalej() { wizKrok(Math.min(3, wizAktualnyKrok + 1)); }
function wizWstecz() {
    const platforma = document.getElementById('platformaSklepu')?.value;
    wizKrok(Math.max(1, wizAktualnyKrok - 1 - (platforma === 'csv' && wizAktualnyKrok === 3 ? 1 : 0)));
}
function wybierzPlatforme(platforma) {
    const sel = document.getElementById('platformaSklepu');
    if (sel) sel.value = platforma;
    zmienPlatformeSklepu();
    wizKrok(platforma === 'csv' ? 3 : 2);
}

// "Test Connection": sprawdza klucze PRZED zapisaniem konfiguracji i pokazuje liczbę produktów.
async function testujPolaczenieSklepu() {
    if (window.jestDemo) { pokazToast(t('demo_config_unavailable'), 'info'); return; }
    const platforma = document.getElementById('platformaSklepu')?.value || 'shopify';
    const storeUrl = document.getElementById('storeUrl')?.value?.trim();
    const consumerKey = document.getElementById('consumerKey')?.value?.trim();
    const consumerSecret = document.getElementById('consumerSecret')?.value?.trim();
    const wynik = document.getElementById('wizTestWynik');
    const btn = document.getElementById('btnTestConnection');
    const ustaw = (tekst, klasa) => { if (wynik) { wynik.textContent = tekst; wynik.className = 'wizard-test-result ' + klasa; } };

    const brak = platforma === 'shopify' ? (!storeUrl || !consumerSecret) : (!storeUrl || !consumerKey || !consumerSecret);
    if (brak) { ustaw(t('woo_missing_fields_' + platforma), 'err'); return; }

    if (btn) btn.disabled = true;
    ustaw(t('wiz_testing'), 'info');
    const data = await apiFetch('/test-polaczenia', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ platforma, storeUrl, consumerKey, consumerSecret })
    });
    if (btn) btn.disabled = false;

    if (data?.success) {
        let tekst = t('wiz_test_ok').replace('{n}', data.produkty);
        if (data.waluta) {
            tekst += ' ' + t('wiz_test_currency').replace('{c}', data.waluta);
            const sel = document.getElementById('currency');
            if (sel && sel.value === 'AUTO' && [...sel.options].some(o => o.value === data.waluta)) { sel.value = data.waluta; walutaSklepu = data.waluta; }
        }
        if (data.brakUprawnienWrite) tekst += ' ' + t('wiz_test_no_write');
        ustaw('✓ ' + tekst, data.brakUprawnienWrite ? 'warn' : 'ok');
    } else {
        ustaw('✕ ' + (data?.error || t('wiz_test_fail')), 'err');
    }
}

// Zapisuje globalny, domyślny procent Floor Price - dotyczy wszystkich
// produktów bez własnego, indywidualnego ustawienia.
async function zapiszFloorPriceGlobalny() {
    const input = document.getElementById('floorPriceGlobalny');
    const procent = parseFloat(input?.value);
    if (isNaN(procent) || procent < 1 || procent > 99) {
        pokazToast('Procent Floor Price musi być liczbą od 1 do 99.', 'error');
        return;
    }
    const data = await apiFetch('/floor-price-globalny', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ procent })
    });
    if (data?.success) {
        globalnyProcentFloorPrice = procent;
        pokazToast(`Domyślny Floor Price ustawiony na ${procent}%.`, 'success');
        renderujTabele(globalnyKatalog);
    } else {
        pokazToast(data?.error || 'Błąd zapisu.', 'error');
    }
}

// Nadpisuje Floor Price dla JEDNEGO, konkretnego produktu - przydatne przy
// wąskomarżowych produktach, gdzie globalny procent byłby zbyt niski
// (mógłby zejść poniżej realnego kosztu zakupu).
async function edytujFloorPriceProduktu(id, aktualnyProcent) {
    const wpisany = prompt(tpAuto(`Ustaw indywidualny procent Floor Price dla tego produktu (1-99).\nZostaw puste, żeby użyć globalnego ustawienia (${globalnyProcentFloorPrice}%).`), aktualnyProcent);
    if (wpisany === null) return; // anulowano

    const procent = wpisany.trim() === '' ? null : parseFloat(wpisany);
    if (procent !== null && (isNaN(procent) || procent < 1 || procent > 99)) {
        pokazToast('Procent Floor Price musi być liczbą od 1 do 99.', 'error');
        return;
    }
    const data = await apiFetch(`/produkty/${id}/floor-price`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ procent })
    });
    if (data?.success) {
        pokazToast(procent === null ? 'Przywrócono globalne ustawienie Floor Price.' : `Floor Price dla tego produktu ustawiony na ${procent}%.`, 'success');
        pobierzDane();
    } else {
        pokazToast(data?.error || 'Błąd zapisu.', 'error');
    }
}

let okresPlanu = 'mc';

// Waluta rozliczenia planów: zapamiętana wartość, a gdy jej nie ma - dobrana
// do języka interfejsu (EN -> USD, DE/FR/ES -> EUR, PL -> PLN).
let walutaPlanu = (function () {
    let z = null;
    try { z = localStorage.getItem('waluta_planu_priceai'); } catch (e) {}
    if (['PLN', 'USD', 'EUR'].includes(z)) return z;
    const j = (typeof window !== 'undefined' && window.aktualnyJezyk) || (function () { try { return localStorage.getItem('jezyk_priceai'); } catch (e) { return null; } })() || 'pl';
    return j === 'en' ? 'USD' : (['de', 'fr', 'es'].includes(j) ? 'EUR' : 'PLN');
})();

function ustawOkresPlanu(okres, btnEl) {
    okresPlanu = okres;
    document.querySelectorAll('#btnOkresMc, #btnOkresRok').forEach(b => b.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');
    renderujPlany(window.cennik);
}

function ustawWalutePlanu(waluta) {
    if (!['PLN', 'USD', 'EUR'].includes(waluta)) return;
    walutaPlanu = waluta;
    try { localStorage.setItem('waluta_planu_priceai', waluta); } catch (e) {}
    renderujPlany(window.cennik);
}

function formatujCenePlanu(kwota, waluta) {
    return waluta === 'USD' ? '$' + kwota : (waluta === 'EUR' ? '€' + kwota : kwota + ' ' + (window.aktualnyJezyk && window.aktualnyJezyk !== 'pl' ? 'PLN' : 'zł'));
}

async function otworzModalPlanow() {
    const modal = document.getElementById('planModal');
    if (modal) modal.style.display = 'flex';

    if (!window.cennik) {
        const dane = await apiFetch('/plany');
        window.cennik = dane;
    }
    renderujPlany(window.cennik);
}

function renderujPlany(cennik) {
    const kontener = document.getElementById('planyLista');
    if (!kontener || !cennik) return;
    document.querySelectorAll('#planModal .waluta-tab').forEach(b => b.classList.toggle('active', b.dataset.waluta === walutaPlanu));

    // STARTER i PRO są znowu widoczne na liście wyboru (wcześniej były celowo
    // schowane). Zostają też w planyPlatne niżej, bo klienci na tych planach
    // muszą widzieć przycisk "Zarządzaj subskrypcją" do swojego Stripe.
    const planyPlatne = ['STARTER', 'PRO', 'BUSINESS', 'SCALE', 'ENTERPRISE'];
    const wrapperSubskrypcji = document.getElementById('zarzadzajSubskrypcjaWrapper');
    if (wrapperSubskrypcji) {
        wrapperSubskrypcji.style.display = planyPlatne.includes(window.planUzytkownika) ? 'block' : 'none';
    }

    // CORPORATE i UNLIMITED to plany "kontaktowe" - nie mają samoobsługowego
    // zakupu przez Stripe, tylko przycisk kierujący do kontaktu mailowego
    // (ustalenia indywidualne, nadanie planu ręcznie przez admina).
    const planyKontaktowe = ['CORPORATE', 'UNLIMITED'];
    const kolejnosc = ['STARTER', 'PRO', 'BUSINESS', 'SCALE', 'ENTERPRISE', 'CORPORATE', 'UNLIMITED'];
    kontener.innerHTML = kolejnosc.map(nazwa => {
        const p = cennik[nazwa];
        if (!p) return '';
        const kontaktowy = planyKontaktowe.includes(nazwa);
        const cenyW = (p.ceny && p.ceny[walutaPlanu]) || null;
        const kwota = cenyW ? (okresPlanu === 'rok' ? cenyW.rok : cenyW.mc) : (okresPlanu === 'rok' ? p.cena_rok : p.cena_mc);
        const cena = formatujCenePlanu(kwota, cenyW ? walutaPlanu : 'PLN');
        const jednostka = okresPlanu === 'rok' ? t('period_year_short') : t('period_month_short');
        const aktywny = window.planUzytkownika === nazwa;
        const przyciskHtml = kontaktowy
            ? `<a href="mailto:kontakt.priceaicloud@gmail.com?subject=${encodeURIComponent('Plan ' + nazwa + ' - zapytanie')}" class="btn-success" style="width:100%; display:inline-block; box-sizing:border-box; text-decoration:none;">
                    ${t('contact_us_btn')}
                </a>`
            : `<button class="${aktywny ? 'btn-cancel' : 'btn-success'}" style="width:100%;" ${aktywny ? 'disabled' : ''} onclick="aktywujPlan('${nazwa}')">
                    ${aktywny ? t('current_plan') : t('choose_plan')}
                </button>`;
        return `
            <div style="background:#0f172a; border:1px solid ${aktywny ? '#4f46e5' : '#334155'}; border-radius:10px; padding:22px; text-align:center;">
                <h4 style="color:#818cf8; margin:0 0 10px 0;">${nazwa}</h4>
                <div style="font-size:28px; font-weight:700; color:#f8fafc; margin-bottom:4px;">${cena}</div>
                <div style="font-size:12px; color:#94a3b8; margin-bottom:18px;">/ ${jednostka}</div>
                <div style="font-size:13px; color:#cbd5e1; margin-bottom:6px;">🎟️ ${p.tokeny} ${t('ai_tokens_label').toLowerCase()}/${t('period_month_short')}</div>
                <div style="font-size:13px; color:#cbd5e1; margin-bottom:18px;">📦 ${p.produkty} ${t('products_label')}</div>
                ${(!aktywny && !kontaktowy) ? `<div style="font-size:12px; color:#4ade80; font-weight:600; margin-bottom:14px;">✨ ${t('trial_badge')}</div>` : ''}
                ${przyciskHtml}
            </div>
        `;
    }).join('');
}

async function aktywujPlan(nazwa) {
    // WAŻNE: przekazujemy TERAZ, na jaki okres rozliczeniowy klient patrzył
    // (okresPlanu - zmienna sterująca zakładkami "Miesięcznie"/"Rocznie" w
    // tym samym modalu) - wcześniej tego nie robiliśmy, więc kliknięcie
    // "Wybierz" ZAWSZE tworzyło subskrypcję miesięczną, nawet gdy klient
    // patrzył akurat na cenę roczną. Teraz backend dostaje jednoznaczną
    // informację, którą z dwóch cen (miesięczną czy roczną) faktycznie
    // wybrać.
    const data = await apiFetch('/stripe/checkout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: nazwa, okres: okresPlanu, waluta: walutaPlanu })
    });
    if (data?.success && data.url) {
        // Przekierowanie na hostowaną przez Stripe stronę płatności - nie
        // ma tu żadnej "aktywacji" po naszej stronie w tym momencie, to
        // nastąpi dopiero po prawdziwej płatności, przez webhook.
        window.location.href = data.url;
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
    }
}

async function zarzadzajSubskrypcja() {
    const data = await apiFetch('/stripe/portal', { method: 'POST' });
    if (data?.success && data.url) {
        window.location.href = data.url;
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
    }
}

function otworzUsuniecieKonta() {
    document.getElementById('planModal').style.display = 'none';
    document.getElementById('usunKontoError').innerText = '';
    document.getElementById('usunKontoHaslo').value = '';
    document.getElementById('usunKontoModal').style.display = 'flex';
}

async function usunKonto() {
    const haslo = document.getElementById('usunKontoHaslo').value;
    const errEl = document.getElementById('usunKontoError');
    errEl.innerText = '';
    if (!haslo) { errEl.innerText = t('reset_password_too_short'); return; }
    const data = await apiFetch('/usun-konto', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ haslo })
    });
    if (data?.success) {
        // Konto i cała jego zawartość skasowane po stronie serwera -
        // wracamy na stronę logowania, sesja już nie istnieje.
        window.location.href = 'landing.html';
    } else {
        errEl.innerText = data?.error || t('ai_error');
    }
}

// ============== USTAWIENIA KONTA (ikona zębatki) ==============
function otworzUstawienia() {
    document.getElementById('zmienHasloError').innerText = '';
    document.getElementById('ustawieniaObecneHaslo').value = '';
    document.getElementById('ustawieniaNoweHaslo').value = '';
    document.getElementById('ustawieniaPotwierdzHaslo').value = '';
    document.getElementById('ustawieniaModal').style.display = 'flex';
}

async function zmienHasloZalogowany() {
    const obecneHaslo = document.getElementById('ustawieniaObecneHaslo').value;
    const noweHaslo = document.getElementById('ustawieniaNoweHaslo').value;
    const potwierdzenie = document.getElementById('ustawieniaPotwierdzHaslo').value;
    const errEl = document.getElementById('zmienHasloError');
    errEl.innerText = '';

    if (!obecneHaslo) { errEl.innerText = t('settings_current_password_required'); return; }
    if (!noweHaslo || noweHaslo.length < 6) { errEl.innerText = t('reset_password_too_short'); return; }
    if (noweHaslo !== potwierdzenie) { errEl.innerText = t('settings_password_mismatch'); return; }

    const data = await apiFetch('/ustawienia/zmien-haslo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ obecneHaslo, noweHaslo })
    });
    if (data?.success) {
        pokazToast(t('settings_password_changed_success'), 'success');
        document.getElementById('ustawieniaModal').style.display = 'none';
    } else {
        errEl.innerText = data?.error || t('ai_error');
    }
}

// Ręczne odświeżenie tabeli produktów (przycisk 🔄 obok "Dodaj produkt") -
// wcześniej jedyny sposób na zobaczenie świeżych danych z serwera (np. po
// zmianie ceny konkurencji przez kogoś innego, albo przebiegu harmonogramu
// w tle) było ręczne przeładowanie całej strony przeglądarki.
async function odswiezDaneRecznie() {
    const btn = document.getElementById('btnOdswiez');
    if (btn) { btn.disabled = true; btn.style.opacity = '0.6'; }
    await pobierzDane();
    if (btn) { btn.disabled = false; btn.style.opacity = ''; }
    pokazToast(t('data_refreshed_success'), 'success');
}

// Po powrocie ze Stripe (udana płatność albo rezygnacja) - pokazujemy
// odpowiedni komunikat i czyścimy adres URL, żeby odświeżenie strony nie
// pokazywało tego samego toasta w kółko.
function obslugaPowrotuZeStripe() {
    const parametry = new URLSearchParams(window.location.search);
    const wynikCheckoutu = parametry.get('checkout');
    if (wynikCheckoutu === 'success') {
        pokazToast(t('checkout_success_msg'), 'success');
        sprawdzSesje();
    } else if (wynikCheckoutu === 'cancelled') {
        pokazToast(t('checkout_cancelled_msg'), 'info');
    }
    // Przekierowanie po udanej weryfikacji kodu na landing.html (patrz
    // /api/weryfikuj-kod) - klient wpisuje 6-cyfrowy kod z maila, po
    // potwierdzeniu trafia tutaj z tym parametrem w adresie.
    if (parametry.get('weryfikacja') === 'sukces') {
        pokazToast(t('verify_success_msg'), 'success');
    }
    if (wynikCheckoutu || parametry.get('weryfikacja')) {
        window.history.replaceState({}, document.title, window.location.pathname);
    }
}

// ============== TOASTY ==============
function pokazToast(tresc, typ = 'info', opcje = {}) {
    const container = document.getElementById('toastContainer');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast ${typ}`;

    // Domyślnie zwykły tekst - jak dotychczas. Opcjonalnie (opcje.wyjasnienie)
    // dodajemy klikalny link otwierający krótkie, JEDNORAZOWO klikane
    // wyjaśnienie - żeby nie zmuszać nikogo do potwierdzania tego samego
    // komunikatu za każdym razem, gdy zdarzenie jest rutynowe (np. duży sklep
    // blokujący automatyczny odczyt ceny).
    if (opcje.wyjasnienie) {
        toast.innerHTML = `<div></div><button onclick="${opcje.wyjasnienie}" style="background:none; border:none; padding:0; margin-top:6px; font-size:12px; color:#a5b4fc; text-decoration:underline; cursor:pointer;">${tpAuto('Dlaczego?')}</button>`;
        toast.firstChild.innerText = tpAuto(tresc);
    } else {
        toast.innerText = tpAuto(tresc);
    }

    container.appendChild(toast);
    const czasWidocznosci = opcje.wyjasnienie ? 6000 : 3500; // dłużej widoczny, jeśli ma dodatkowy link do kliknięcia
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    }, czasWidocznosci);
}

// ============== MODAL POTWIERDZENIA ==============
function potwierdz(tresc, onConfirm) {
    const modal = document.getElementById('confirmModal');
    const textEl = document.getElementById('confirmText');
    const btn = document.getElementById('confirmActionBtn');
    if (!modal || !textEl || !btn) return;

    // Reset do domyślnego wyglądu na start KAŻDEGO wywołania - inaczej zmiany
    // wprowadzone przez specjalne przypadki (np. otworzWyjasnienieOdczytuCeny)
    // "uciekałyby" do kolejnych, zwykłych potwierdzeń przez ten sam,
    // współdzielony modal (cloneNode niżej kopiuje bieżący styl przycisku).
    const tytulEl = document.querySelector('#confirmModal h3');
    if (tytulEl) tytulEl.innerText = t('confirm_title');
    const btnAnulujReset = document.querySelector('#confirmModal .btn-cancel');
    if (btnAnulujReset) btnAnulujReset.style.display = '';
    btn.classList.add('btn-danger');
    btn.style.background = '';
    btn.innerText = t('btn_confirm');

    textEl.innerText = tpAuto(tresc);
    modal.style.display = 'flex';

    const nowyBtn = btn.cloneNode(true);
    btn.parentNode.replaceChild(nowyBtn, btn);
    nowyBtn.addEventListener('click', () => {
        zamknijPotwierdzenie();
        onConfirm();
    });
}

function zamknijPotwierdzenie() {
    const modal = document.getElementById('confirmModal');
    if (modal) modal.style.display = 'none';
}

// ============== DODAWANIE PRODUKTU ==============
function otworzModalDodawania() {
    const modal = document.getElementById('addProductModal');
    if (modal) modal.style.display = 'flex';
}

async function dodajProdukt() {
    const nazwa = document.getElementById('newProdNazwa')?.value.trim();
    const ean = document.getElementById('newProdEan')?.value.trim();
    const twoja_cena = document.getElementById('newProdTwojaCena')?.value;
    const cena_konkurencji = document.getElementById('newProdCenaKonkurencji')?.value;
    const url_konkurencja = document.getElementById('newProdUrl')?.value.trim();
    const waluta = document.getElementById('newProdWaluta')?.value;
    const kraj = document.getElementById('newProdKraj')?.value;

    if (!nazwa || !twoja_cena) { pokazToast('Podaj przynajmniej nazwę produktu i Twoją cenę.', 'error'); return; }

    const data = await apiFetch('/produkty', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nazwa, ean, twoja_cena, cena_konkurencji, url_konkurencja, waluta, kraj })
    });

    if (data?.success) {
        document.getElementById('addProductModal').style.display = 'none';
        ['newProdNazwa', 'newProdEan', 'newProdTwojaCena', 'newProdCenaKonkurencji', 'newProdUrl', 'newProdKraj'].forEach(id => {
            const el = document.getElementById(id); if (el) el.value = '';
        });
        pokazToast('Produkt dodany. Wygeneruj dla niego sugestię AI.', 'success');
        pobierzDane();
    } else {
        pokazToast(data?.error || 'Błąd podczas dodawania produktu.', 'error');
    }
}

// ============== ASYSTENT POMOCY AI ==============
let historiaAsystenta = [];
let asystentOtwarty = false;

function przelaczAsystenta() {
    asystentOtwarty = !asystentOtwarty;
    const panel = document.getElementById('panelAsystenta');
    if (panel) panel.style.display = asystentOtwarty ? 'flex' : 'none';

    if (asystentOtwarty && historiaAsystenta.length === 0) {
        dodajWiadomoscAsystenta('assistant', t('assistant_greeting'));
    }
}

function dodajWiadomoscAsystenta(rola, tresc) {
    const kontener = document.getElementById('wiadomosciAsystenta');
    if (!kontener) return;
    const bubble = document.createElement('div');
    bubble.style.cssText = rola === 'user'
        ? 'align-self:flex-end; background:#4f46e5; color:#fff; padding:9px 13px; border-radius:12px 12px 2px 12px; max-width:85%;'
        : 'align-self:flex-start; background:#0f172a; color:#e2e8f0; padding:9px 13px; border-radius:12px 12px 12px 2px; max-width:85%; border:1px solid #334155;';
    bubble.innerText = tresc;
    kontener.appendChild(bubble);
    kontener.scrollTop = kontener.scrollHeight;
}

async function wyslijPytanieAsystentowi() {
    const input = document.getElementById('inputAsystenta');
    const pytanie = input?.value.trim();
    if (!pytanie) return;

    dodajWiadomoscAsystenta('user', pytanie);
    historiaAsystenta.push({ rola: 'user', tresc: pytanie });
    if (input) input.value = '';

    const kontener = document.getElementById('wiadomosciAsystenta');
    const wskaznikPisania = document.createElement('div');
    wskaznikPisania.id = 'wskaznikPisaniaAsystenta';
    wskaznikPisania.style.cssText = 'align-self:flex-start; color:#64748b; font-size:12px; padding:4px 13px;';
    wskaznikPisania.innerText = t('assistant_typing');
    kontener.appendChild(wskaznikPisania);
    kontener.scrollTop = kontener.scrollHeight;

    const data = await apiFetch('/asystent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pytanie, historia: historiaAsystenta, jezyk: window.aktualnyJezyk || 'pl' })
    });

    document.getElementById('wskaznikPisaniaAsystenta')?.remove();

    if (data?.success) {
        dodajWiadomoscAsystenta('assistant', data.odpowiedz);
        historiaAsystenta.push({ rola: 'assistant', tresc: data.odpowiedz });
    } else {
        dodajWiadomoscAsystenta('assistant', data?.error || t('ai_error'));
    }
}
let idProduktuDlaLinku = null;

async function zmienKrajProduktu(id, aktualnyKraj) {
    const kody = 'pl, de, fr, es, it, nl, at, be, pt, ie, us, gb, ch, jp, ca, au, se, no, dk, cz, cn, in, br, mx';
    const nowyKraj = prompt(`${t('country_prompt')}\n(${kody})`, aktualnyKraj || '');
    if (nowyKraj === null) return;

    const data = await apiFetch(`/produkty/${id}/kraj`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kraj: nowyKraj.trim().toLowerCase() })
    });

    if (data?.success) {
        pokazToast(t('country_saved'), 'success');
        pobierzDane();
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
    }
}

function ustawLinkKonkurencji(id) {
    idProduktuDlaLinku = id;
    const input = document.getElementById('linkModalInput');
    if (input) input.value = '';
    const modal = document.getElementById('linkModal');
    if (modal) modal.style.display = 'flex';
}

async function zapiszLinkKonkurencji() {
    const url = document.getElementById('linkModalInput')?.value.trim();
    if (!url || !idProduktuDlaLinku) { pokazToast(t('enter_competitor_url'), 'error'); return; }

    const data = await apiFetch(`/produkty/${idProduktuDlaLinku}/url-konkurencji`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
    });

    if (data?.success) {
        document.getElementById('linkModal').style.display = 'none';
        pokazToast(t('link_saved'), 'success');
        pobierzDane();
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
    }
}

async function pobierzCeneKonkurencji(id, btnEl) {
    if (btnEl) { btnEl.disabled = true; btnEl.innerText = t('fetching_price'); }

    const data = await apiFetch(`/produkty/${id}/pobierz-cene-konkurencji`, { method: 'POST' });

    if (data?.success) {
        pokazToast(`${t('competitor_price_fetched')}: ${data.cena_konkurencji}`, 'success');
        pobierzDane();
    } else if (data?.error && data.error.includes('odczytać ceny')) {
        // To konkretny, rutynowy typ błędu (strona nie udostępniła danych w
        // rozpoznawalnym formacie, często z powodu zabezpieczeń antybotowych
        // dużych sklepów) - profesjonalny komunikat + opcjonalne wyjaśnienie,
        // zamiast surowego komunikatu technicznego.
        pokazToast('Nie udało się automatycznie odczytać ceny z tej strony. Sprawdź ją ręcznie, klikając w link do oferty.', 'error', { wyjasnienie: 'otworzWyjasnienieOdczytuCeny()' });
        if (btnEl) { btnEl.disabled = false; btnEl.innerText = `🔍 ${t('fetch_price')}`; }
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
        if (btnEl) { btnEl.disabled = false; btnEl.innerText = `🔍 ${t('fetch_price')}`; }
    }
}

// Krótkie, JEDNORAZOWO wywoływane (na życzenie, przez link "Dlaczego?")
// wyjaśnienie najczęstszej przyczyny nieudanego automatycznego odczytu ceny.
// Celowo NIE pokazujemy tego jako wymuszony modal przy każdym błędzie - to
// zdarzenie jest rutynowe przy większych, dobrze chronionych sklepach, więc
// wymaganie kliknięcia "Rozumiem" za każdym razem szybko by zmęczyło.
function otworzWyjasnienieOdczytuCeny() {
    potwierdz(
        'Niektóre sklepy (zwłaszcza duże sieciówki) stosują zabezpieczenia utrudniające automatyczne odczytywanie danych ze strony przez programy komputerowe. W takiej sytuacji system nie jest w stanie samodzielnie potwierdzić aktualnej ceny - zalecamy sprawdzenie jej ręcznie, otwierając link do oferty. To nie jest błąd Twojej konfiguracji.',
        () => {}
    );
    // To czyste wyjaśnienie, nie decyzja do podjęcia - dostosowujemy wygląd
    // współdzielonego modalu potwierdzenia: jeden neutralny przycisk zamiast
    // czerwonego "Potwierdź" + zbędnego w tym kontekście "Anuluj".
    const btn = document.getElementById('confirmActionBtn');
    if (btn) { btn.innerText = tpAuto('Rozumiem'); btn.classList.remove('btn-danger'); btn.style.background = '#4f46e5'; }
    const btnAnuluj = document.querySelector('#confirmModal .btn-cancel');
    if (btnAnuluj) btnAnuluj.style.display = 'none';
    const tytul = document.querySelector('#confirmModal h3');
    if (tytul) tytul.innerText = tpAuto('Dlaczego cena nie została odczytana?');
}

async function znajdzKonkurencjeAutomatycznie(id, btnEl) {
    if (btnEl) { btnEl.disabled = true; btnEl.innerText = t('searching'); }

    const data = await apiFetch(`/produkty/${id}/znajdz-konkurencje-automatycznie`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jezyk: window.aktualnyJezyk || 'pl' })
    });

    if (btnEl) { btnEl.disabled = false; btnEl.innerText = `🌐 ${t('find_automatically')}`; }
    if (typeof data?.tokeny_pozostale === 'number') aktualizujLicznikTokenow(data.tokeny_pozostale);

    if (data?.success && data.propozycja) {
        pokazModalPotwierdzeniaKonkurencji(id, data.propozycja);
    } else {
        pokazToast(data?.error || t('no_match_found'), 'error');
    }
}

// Buduje rozwijaną listę WSZYSTKICH ofert, które przeszły filtry i zostały
// pokazane AI do wyboru (nie tylko tej wybranej) - żeby było widać, czy
// istniały inne, np. tańsze, i dlaczego akurat ta jedna została uznana za
// najlepiej dopasowaną. Domyślnie zwinięta (<details>), żeby nie zaśmiecać
// modalu dla kogoś, kto tego nie potrzebuje.
function zbudujListeKandydatow(propozycja) {
    const kandydaci = propozycja.wszyscyKandydaci;
    if (!Array.isArray(kandydaci) || kandydaci.length <= 1) return ''; // nic ciekawego do pokazania, gdy był tylko jeden kandydat

    const wiersze = kandydaci.map(k => `
        <div style="display:flex; justify-content:space-between; gap:10px; padding:6px 0; border-bottom:1px solid #1e293b; ${k.wybrana ? 'background:#1e1b4b;' : ''}">
            <span style="flex:1; ${k.wybrana ? 'color:#a5b4fc; font-weight:600;' : 'color:#94a3b8;'}">${k.wybrana ? '✓ ' : (k.wRynku ? '• ' : '')}${k.tytul} <span style="color:#64748b;">— ${k.sklep}</span></span>
            <span style="white-space:nowrap; ${k.wybrana ? 'color:#a5b4fc; font-weight:600;' : 'color:#94a3b8;'}">${k.cena}</span>
        </div>
    `).join('');

    return `
        <details style="margin-bottom:12px; font-size:12px;">
            <summary style="cursor:pointer; color:#818cf8; user-select:none;">Zobacz wszystkie znalezione oferty (${kandydaci.length})</summary>
            <div style="margin-top:8px; max-height:180px; overflow-y:auto;">${wiersze}</div>
        </details>
    `;
}

// Panel "Rynek": min / mediana / średnia / max z wielu ofert + pozycja klienta
// + wybór punktu odniesienia. Zwraca HTML; wybór strategii obsługuje
// pokazModalPotwierdzeniaKonkurencji przez przyciski radio [name=mktStrategia].
function zbudujPanelRynku(propozycja) {
    const r = propozycja.rynek;
    if (!r) return '';
    const sym = getSymbol(propozycja.waluta);
    const sklepow = (propozycja.wszyscyKandydaci || []).filter(k => k.wRynku || k.wybrana);
    const nSklepow = new Set(sklepow.map(k => String(k.sklep).toLowerCase())).size || r.liczbaOfert;
    const komorka = (etykieta, wartosc, kolor) => `
        <div style="flex:1; min-width:70px; text-align:center;">
            <div style="font-size:10px; color:#64748b; text-transform:uppercase;">${etykieta}</div>
            <div style="font-weight:700; color:${kolor || '#e2e8f0'};">${wartosc.toFixed(2)}</div>
        </div>`;
    const wybieralne = r.liczbaOfert >= 3;
    const opcja = (klucz, etykieta, zaznaczona) => {
        const st = r.strategie[klucz];
        return `<label style="display:flex; justify-content:space-between; gap:8px; padding:5px 0; font-size:12px; cursor:pointer; color:#cbd5e1;">
            <span><input type="radio" name="mktStrategia" value="${klucz}" ${zaznaczona ? 'checked' : ''}> ${etykieta}</span>
            <span style="color:#94a3b8; white-space:nowrap;">${st.odniesienie.toFixed(2)} → <strong style="color:#818cf8;">${st.propozycja.toFixed(2)} ${sym}</strong></span>
        </label>`;
    };
    return `
        <div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:12px 14px; margin-bottom:14px;">
            <div style="font-weight:700; font-size:13px; margin-bottom:8px;">📊 ${t('mkt_title')}: ${t('mkt_offers').replace('{n}', nSklepow).replace(/^/, r.liczbaOfert + ' ')}</div>
            <div style="display:flex; flex-wrap:wrap; gap:6px; margin-bottom:8px;">
                ${komorka(t('mkt_min'), r.min, '#34d399')}
                ${komorka(t('mkt_median'), r.mediana, '#818cf8')}
                ${komorka(t('mkt_avg'), r.srednia)}
                ${komorka(t('mkt_max'), r.max, '#f87171')}
                ${r.twojaCena !== null ? komorka(t('mkt_yours'), r.twojaCena, '#fbbf24') : ''}
            </div>
            ${r.tanszychOdCiebie !== null ? `<div style="font-size:12px; color:#94a3b8; margin-bottom:8px;">${t('mkt_cheaper').replace('{n}', r.tanszychOdCiebie).replace('{m}', r.liczbaOfert)}</div>` : ''}
            ${wybieralne ? `
                <div style="font-size:11px; color:#64748b; text-transform:uppercase; margin-bottom:2px;">${t('mkt_strategy')}</div>
                ${opcja('mediana', t('mkt_s_median'), true)}
                ${opcja('srednia', t('mkt_s_avg'), false)}
                ${opcja('najtansza', t('mkt_s_min'), false)}
                ${r.floorCena !== null ? `<div style="font-size:11px; color:#64748b; margin-top:4px;">🛡️ ${t('mkt_floor_note')} (${r.floorCena.toFixed(2)} ${sym})</div>` : ''}
            ` : `<div style="font-size:11px; color:#fbbf24;">${t('mkt_few')}</div>`}
        </div>`;
}

function pokazModalPotwierdzeniaKonkurencji(id, propozycja) {
    const tresc = document.getElementById('potwierdzKonkurencjeTresc');
    if (tresc) {
        // Szczegółowe sygnały nadal tu są (nic nie znika), ale teraz są
        // DRUGORZĘDNE - pierwsze co widać to jeden, scalony wskaźnik pewności
        // (liczony po stronie serwera z tych samych sygnałów), żeby ocena
        // "czy warto zaufać tej propozycji" nie wymagała czytania 3-4 osobnych linijek.
        const szczegoly = [];
        szczegoly.push(
            propozycja.zrodloWyszukiwania === 'EAN'
                ? `<span style="color:#34d399;">${tpAuto('✅ Dopasowano po kodzie EAN')}</span>`
                : `<span style="color:#fbbf24;">${tpAuto('⚠️ Dopasowano po nazwie (brak/nietrafione EAN)')}</span>`
        );
        szczegoly.push(
            propozycja.zweryfikowanoNaStronie
                ? `<span style="color:#34d399;">${tpAuto('✅ Cena zweryfikowana na żywo na stronie sklepu')}${propozycja.zrodloWeryfikacji === 'ai' ? (' ' + tpAuto('(przez AI, dane strukturalne strony nie zawierały ceny)')) : ''}</span>`
                : `<span style="color:#fbbf24;">${tpAuto('⚠️ Cena z wyników wyszukiwania (niezweryfikowana, może być nieaktualna)')}</span>`
        );
        if (propozycja.mozliwaRozbieznoscCen) {
            szczegoly.push(`<span style="color:#f87171;">${tpAuto('🚨 Cena w danych strony i cena widoczna różnią się - sprawdź ręcznie')}</span>`);
        }
        if (propozycja.dostepnoscOferty === 'niedostepny') {
            szczegoly.push(`<span style="color:#f87171;">${tpAuto('🚫 Produkt może być niedostępny u konkurenta')}</span>`);
        } else if (propozycja.dostepnoscOferty === 'dostepny') {
            szczegoly.push(`<span style="color:#34d399;">${tpAuto('✅ Produkt dostępny u konkurenta')}</span>`);
        }

        const pewnosc = propozycja.pewnoscDopasowania || { etykieta: 'Nieznana', punkty: 50 };
        const kolorPewnosci = pewnosc.etykieta === 'Wysoka' ? '#34d399' : pewnosc.etykieta === 'Niska' ? '#f87171' : '#fbbf24';

        tresc.innerHTML = `
            <div style="display:flex; align-items:center; gap:10px; background:#0f172a; border:1px solid ${kolorPewnosci}; border-radius:8px; padding:10px 14px; margin-bottom:14px;">
                <div style="font-size:22px;">${pewnosc.etykieta === 'Wysoka' ? '🟢' : pewnosc.etykieta === 'Niska' ? '🔴' : '🟡'}</div>
                <div>
                    <div style="font-weight:700; color:${kolorPewnosci}; font-size:14px;">${tpAuto('Pewność dopasowania: ' + pewnosc.etykieta + ' (' + pewnosc.punkty + '%)').replace(pewnosc.etykieta, tpAuto(pewnosc.etykieta))}</div>
                    <div style="font-size:11px; color:#94a3b8;">${tpAuto('Wyliczona na podstawie źródła dopasowania, weryfikacji ceny, dostępności i spójności danych.')}</div>
                </div>
            </div>
            <div style="margin-bottom:10px;"><strong>${propozycja.tytul}</strong></div>
            <div style="margin-bottom:6px;">💰 <strong id="mktCenaZapisu" style="color:#818cf8;">${propozycja.cena} ${getSymbol(propozycja.waluta)}</strong> — ${propozycja.sklep}${propozycja.punktOdniesienia === 'mediana' ? ' <span style="font-size:11px; color:#64748b;">(' + t('mkt_ref') + ': ' + t('mkt_median').toLowerCase() + ')</span>' : ''}</div>
            ${zbudujPanelRynku(propozycja)}
            <div style="margin-bottom:8px; font-size:11px; display:flex; flex-direction:column; gap:3px; color:#cbd5e1;">${szczegoly.join('')}</div>
            <div style="margin-bottom:12px; font-size:13px; color:#94a3b8;">🤖 ${propozycja.uzasadnienie}</div>
            ${zbudujListeKandydatow(propozycja)}
            ${propozycja.link ? `<a href="${propozycja.link}" target="_blank" style="color:#d97706; font-size:13px;">${t('open_link_to_verify')} ↗</a>` : ''}
        `;
    }
    const modal = document.getElementById('potwierdzKonkurencjeModal');
    if (modal) modal.style.display = 'flex';

    // Cena zapisywana jako odniesienie zależy od wybranej strategii rynku.
    let cenaDoZapisu = propozycja.cena;
    document.querySelectorAll('input[name="mktStrategia"]').forEach(radio => {
        radio.addEventListener('change', () => {
            const st = propozycja.rynek && propozycja.rynek.strategie[radio.value];
            if (!st) return;
            cenaDoZapisu = st.odniesienie.toFixed(2);
            const el = document.getElementById('mktCenaZapisu');
            if (el) el.textContent = `${cenaDoZapisu} ${getSymbol(propozycja.waluta)}`;
        });
    });

    const btn = document.getElementById('potwierdzKonkurencjeBtn');
    if (btn) {
        const nowyBtn = btn.cloneNode(true);
        btn.parentNode.replaceChild(nowyBtn, btn);
        nowyBtn.addEventListener('click', async () => {
            const wynik = await apiFetch(`/produkty/${id}/potwierdz-konkurencje`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ cena: cenaDoZapisu, link: propozycja.link, sklep: propozycja.sklep })
            });
            document.getElementById('potwierdzKonkurencjeModal').style.display = 'none';
            if (wynik?.success) {
                pokazToast(t('competitor_saved'), 'success');
                pobierzDane();
            } else {
                pokazToast(wynik?.error || t('ai_error'), 'error');
            }
        });
    }
}

async function generujSugestieAI(id, btnEl, wymus = false) {
    if (btnEl) { btnEl.disabled = true; btnEl.innerText = t('analyzing'); }
    const data = await apiFetch(`/ai-sugestia/${id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jezyk: window.aktualnyJezyk || 'pl', wymus })
    });

    if (data?.success) {
        if (data.zbuforowane) {
            pokazToast(t('ai_cached_reused'), 'info');
        } else {
            pokazToast(t('ai_suggestion_generated'), 'success');
            if (typeof data.tokeny_pozostale === 'number') aktualizujLicznikTokenow(data.tokeny_pozostale);
        }
        pobierzDane();
    } else if (data?.limit_tokenow) {
        pokazToast(data.error, 'error');
        if (btnEl) { btnEl.disabled = false; btnEl.innerText = t('btn_generate_ai'); }
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
        if (btnEl) { btnEl.disabled = false; btnEl.innerText = t('btn_generate_ai'); }
    }
}

// Zbiorcza analiza AI dla zaznaczonych produktów (maks. 10) - JEDNO zapytanie
// do modelu zamiast osobnego na każdy produkt, co realnie obniża koszt.
async function generujSugestieAIWsadowo() {
    const zaznaczoneId = [...document.querySelectorAll('.prod-checkbox:checked')].map(cb => parseInt(cb.value, 10));
    if (zaznaczoneId.length === 0) { pokazToast(t('select_products_first'), 'error'); return; }
    if (zaznaczoneId.length > 10) { pokazToast(t('max_10_at_once'), 'error'); return; }

    const data = await apiFetch('/ai-sugestia-wsadowo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids: zaznaczoneId, jezyk: window.aktualnyJezyk || 'pl' })
    });

    if (data?.success) {
        const nowe = data.wyniki.filter(w => !w.zbuforowane).length;
        const zCache = data.wyniki.filter(w => w.zbuforowane).length;
        pokazToast(`${t('ai_batch_done')}: ${nowe} ${t('ai_batch_new')}, ${zCache} ${t('ai_batch_cached')}.`, 'success');
        if (window.tokenyAI !== undefined) aktualizujLicznikTokenow(window.tokenyAI - data.tokeny_uzyte);
        pobierzDane();
    } else if (data?.limit_tokenow) {
        pokazToast(data.error, 'error');
    } else {
        pokazToast(data?.error || t('ai_error'), 'error');
    }
}

// ============== SZYBKI WYBÓR GODZINY HARMONOGRAMU ==============
function ustawGodzine(godzina, btnEl) {
    const input = document.getElementById('autoRepriceTime');
    if (input) input.value = godzina;
    document.querySelectorAll('.time-preset-btn').forEach(b => b.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');
}

// ============== PRZEŁĄCZANIE ZAKŁADEK ==============
function zmienZakladke(idSekcji, btnEl) {
    document.querySelectorAll('.hub-section').forEach(s => s.classList.remove('active'));
    document.querySelectorAll('.hub-nav-tab').forEach(t => t.classList.remove('active'));
    document.getElementById(`section-${idSekcji}`).classList.add('active');
    btnEl.classList.add('active');
    if (idSekcji === 'katalog') renderujKatalogZakladka();
    if (idSekcji === 'zamowienia') pobierzZamowienia();
    if (idSekcji === 'magazyn') pobierzMagazyn();
    if (idSekcji === 'synchronizacja') pobierzStatusHarmonogramu();
}

// ============== STATUS HARMONOGRAMU W TLE (kolejka wielu klientów) ==============
async function pobierzStatusHarmonogramu() {
    const dane = await apiFetch('/harmonogram/status');
    const box = document.getElementById('statusHarmonogramuBox');
    if (!box) return;

    if (!dane) { box.style.display = 'none'; return; }
    box.style.display = 'block';

    const etykietaEl = document.getElementById('statusHarmonogramuEtykieta');
    const pasekEl = document.getElementById('statusHarmonogramuPasek');
    const tekstEl = document.getElementById('statusHarmonogramuTekst');

    const mapaStatusow = {
        oczekuje: { tekst: tpAuto('W kolejce'), kolor: '#475569' },
        w_trakcie: { tekst: tpAuto('W trakcie'), kolor: '#4f46e5' },
        gotowe: { tekst: tpAuto('Zakończono'), kolor: '#059669' },
        blad: { tekst: tpAuto('Błąd'), kolor: '#dc2626' }
    };
    const info = mapaStatusow[dane.status] || mapaStatusow.oczekuje;
    if (etykietaEl) { etykietaEl.innerText = info.tekst; etykietaEl.style.background = info.kolor; etykietaEl.style.color = '#fff'; }

    const lacznie = dane.produktow_lacznie || 0;
    const przetworzono = dane.produktow_przetworzonych || 0;
    const procent = lacznie > 0 ? Math.round((przetworzono / lacznie) * 100) : (dane.status === 'gotowe' ? 100 : 0);
    if (pasekEl) { pasekEl.style.width = `${procent}%`; pasekEl.style.background = info.kolor; }

    if (tekstEl) {
        if (dane.status === 'blad') {
            tekstEl.innerText = tpAuto('Błąd: {0}').replace('{0}', dane.blad ? dane.blad : tpAuto('nieznany'));
        } else if (lacznie > 0) {
            tekstEl.innerText = tpAuto(`Sprawdzono ${przetworzono} z ${lacznie} produktów.`);
        } else {
            tekstEl.innerText = tpAuto(dane.status === 'oczekuje' ? 'Oczekuje na wolne miejsce w kolejce...' : 'Brak produktów do sprawdzenia w tym przebiegu.');
        }
    }

    // Odpytuj częściej, dopóki przebieg trwa - żeby pasek postępu faktycznie
    // się ruszał, a nie wymagał ręcznego odświeżania strony.
    if (dane.status === 'oczekuje' || dane.status === 'w_trakcie') {
        clearTimeout(window._statusHarmonogramuTimeout);
        window._statusHarmonogramuTimeout = setTimeout(pobierzStatusHarmonogramu, 5000);
    }
}

// ============== STATUS POŁĄCZENIA ==============
function ustawStatusPolaczenia(polaczono) {
    const badge = document.getElementById('crawlerStatusBadge');
    const textEl = document.getElementById('crawlerStatusText');
    if (!badge || !textEl) return;
    if (polaczono) {
        badge.style.background = '#059669';
        textEl.setAttribute('data-i18n', 'crawler_status_connected');
    } else {
        badge.style.background = '#475569';
        textEl.setAttribute('data-i18n', 'crawler_status_disconnected');
    }
    textEl.textContent = t(textEl.getAttribute('data-i18n'));
}

// ============== POBIERANIE DANYCH ==============
function pokazLoadingTabeli() {
    const tbody = document.getElementById('tabela-oferty');
    if (tbody) tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; padding: 40px;"><div class="spinner"></div></td></tr>`;
}

function ustawTrend(elementId, aktualna, poprzednia) {
    const el = document.getElementById(elementId);
    if (!el) return;
    if (poprzednia === undefined || poprzednia === null || isNaN(poprzednia) || parseFloat(poprzednia) === 0) {
        el.innerHTML = '';
        return;
    }
    const zmiana = ((parseFloat(aktualna) - parseFloat(poprzednia)) / parseFloat(poprzednia)) * 100;
    if (Math.abs(zmiana) < 0.05) { el.innerHTML = ''; return; }
    const klasa = zmiana >= 0 ? 'trend-up' : 'trend-down';
    const strzalka = zmiana >= 0 ? '▲' : '▼';
    el.innerHTML = `<span class="${klasa}">${strzalka} ${Math.abs(zmiana).toFixed(1)}%</span>`;
}

async function pobierzDane() {
    pokazLoadingTabeli();

    const [staty, produkty] = await Promise.all([
        apiFetch('/statystyki'),
        apiFetch('/globalne-produkty')
    ]);

    if (staty && staty.length > 0) {
        const m = staty.find(s => s.okres === 'miesiac') || staty[0];
        const w = staty.find(s => s.okres === 'tydzien') || staty[0];
        const walutaWybrana = document.getElementById('currency')?.value;
        const symbol = getSymbol(walutaWybrana && walutaWybrana !== 'AUTO' ? walutaWybrana : m.waluta);

        const setVal = (id, val) => { const el = document.getElementById(id); if (el) el.innerText = formatCena(val, symbol); };
        setVal('val-sales-m', m.sprzedaz);
        setVal('val-profit-m', m.zysk);
        setVal('val-sales-w', w.sprzedaz);
        setVal('val-profit-w', w.zysk);

        // Trend pokazuje się tylko, jeśli backend faktycznie dostarczy dane z poprzedniego okresu
        // (pole poprzedni_sprzedaz / poprzedni_zysk) - bez fikcyjnych wartości.
        ustawTrend('trend-sales-m', m.sprzedaz, m.poprzedni_sprzedaz);
        ustawTrend('trend-profit-m', m.zysk, m.poprzedni_zysk);
        ustawTrend('trend-sales-w', w.sprzedaz, w.poprzedni_sprzedaz);
        ustawTrend('trend-profit-w', w.zysk, w.poprzedni_zysk);
    }

    if (Array.isArray(produkty)) {
        globalnyKatalog = produkty;
        aktualnaStrona = 1;
        renderujTabele(globalnyKatalog);
    } else {
        const tbody = document.getElementById('tabela-oferty');
        if (tbody) tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: #94a3b8; padding: 40px;">${t('empty_products')}</td></tr>`;
        const pag = document.getElementById('paginationBar');
        if (pag) pag.style.display = 'none';
    }
}

function renderujKatalogZakladka() {
    const tbody = document.getElementById('katalog-produktu-tbody');
    if (!tbody) return;

    if (!globalnyKatalog.length) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: #94a3b8; padding: 30px;">${t('catalog_empty')}</td></tr>`;
        return;
    }

    // Pokazujemy wyłącznie realne dane produktu - bez zmyślonej, jednakowej
    // dla wszystkich kategorii; status "w sklepie" odzwierciedla to, czy
    // produkt jest faktycznie powiązany z WooCommerce (woo_produkt_id).
    tbody.innerHTML = globalnyKatalog.map(p => `
        <tr>
            <td><code>#${p.id}</code></td>
            <td><strong>${p.nazwa}</strong></td>
            <td>${p.ean || '-'}</td>
            <td><strong>${p.twoja_cena} ${symbolProduktu(p)}</strong></td>
            <td>${p.woo_produkt_id ? `<span style="color: #34d399;">${t('catalog_active')}</span>` : `<span style="color: #94a3b8;">Tylko lokalnie</span>`}</td>
        </tr>
    `).join('');
}

// ============== SORTOWANIE ==============
function ustawSortowanie(pole) {
    if (aktualneSortowanie.pole === pole) {
        aktualneSortowanie.kierunek *= -1;
    } else {
        aktualneSortowanie = { pole, kierunek: 1 };
    }
    document.querySelectorAll('.sort-icon').forEach(el => el.innerText = '↕');
    const icon = document.getElementById(`sort-${pole}`);
    if (icon) icon.innerText = aktualneSortowanie.kierunek === 1 ? '↑' : '↓';
    aktualnaStrona = 1;
    filtrujProdukty();
}

function posortuj(lista) {
    if (!aktualneSortowanie.pole) return lista;
    const { pole, kierunek } = aktualneSortowanie;
    return [...lista].sort((a, b) => {
        let va = a[pole], vb = b[pole];
        if (pole !== 'nazwa') { va = parseFloat(va); vb = parseFloat(vb); }
        if (va < vb) return -1 * kierunek;
        if (va > vb) return 1 * kierunek;
        return 0;
    });
}

// ============== PAGINACJA ==============
function zmienStrone(delta) {
    aktualnaStrona += delta;
    filtrujProdukty();
}

function stronicuj(lista) {
    const start = (aktualnaStrona - 1) * PRODUKTOW_NA_STRONE;
    return lista.slice(start, start + PRODUKTOW_NA_STRONE);
}

function aktualizujPaginacje(liczbaWszystkich) {
    const pag = document.getElementById('paginationBar');
    if (!pag) return;
    const liczbaStron = Math.max(1, Math.ceil(liczbaWszystkich / PRODUKTOW_NA_STRONE));
    if (aktualnaStrona > liczbaStron) aktualnaStrona = liczbaStron;

    pag.style.display = liczbaWszystkich > PRODUKTOW_NA_STRONE ? 'flex' : 'none';
    document.getElementById('pageInfo').innerText = `${t('page_label')} ${aktualnaStrona} ${t('of_label')} ${liczbaStron}`;
    document.getElementById('btnPrevPage').disabled = aktualnaStrona <= 1;
    document.getElementById('btnNextPage').disabled = aktualnaStrona >= liczbaStron;
}

// ============== TABELA GŁÓWNA ==============
function renderujTabele(produkty) {
    const tbody = document.getElementById('tabela-oferty');
    if (!tbody) return;

    const posortowane = posortuj(produkty);
    aktualizujPaginacje(posortowane.length);
    const naStronie = stronicuj(posortowane);

    if (posortowane.length === 0) {
        // Rozróżniamy dwa różne "puste" stany: brak JAKICHKOLWIEK produktów
        // na koncie (zaproszenie do dodania/skonfigurowania integracji) od
        // braku wyników dla aktywnego filtra/wyszukiwania.
        const wiadomosc = globalnyKatalog.length === 0 ? t('empty_products') : t('no_matches');
        tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: #94a3b8; padding: 40px;">${wiadomosc}</td></tr>`;
        return;
    }

    tbody.innerHTML = naStronie.map(p => {
        const symbol = symbolProduktu(p);
        const procentFloor = (p.floor_price_procent !== null && p.floor_price_procent !== undefined) ? p.floor_price_procent : globalnyProcentFloorPrice;
        const floorPrice = (p.twoja_cena * (procentFloor / 100)).toFixed(2);
        const maSugestie = p.sugerowana_cena !== null && p.sugerowana_cena !== undefined && p.sugerowana_cena !== '';
        const isDanger = maSugestie && parseFloat(p.sugerowana_cena) < parseFloat(floorPrice);

        // Sugestia NIE znika po ponownym "Wyszukaj". Oznaczamy ją jako nieaktualną
        // tylko, gdy cena konkurencji faktycznie zmieniła się od jej wygenerowania,
        // albo gdy minęło 24h - wtedy klient może wygenerować ją od nowa.
        const cenaZmieniona = maSugestie && p.ai_sprawdzona_cena_konkurencji != null
            && String(p.ai_sprawdzona_cena_konkurencji) !== String(p.cena_konkurencji ?? '');
        const starsza24h = maSugestie && p.ai_ostatnio_sprawdzono
            && (Date.now() - new Date(p.ai_ostatnio_sprawdzono).getTime()) >= 24 * 60 * 60 * 1000;
        const sugestiaHtml = maSugestie
            ? `<span class="price-sugg${isDanger ? ' danger' : ''}">${formatCena(p.sugerowana_cena, symbol)}</span>
               ${isDanger ? '<span class="margin-danger">' + tpAuto('⚠️ Poniżej Floor Price') + '</span>' : ''}
               ${cenaZmieniona ? '<div style="color:#fbbf24; font-size:11px; margin-top:2px;">' + tpAuto('⏳ nieaktualna - cena konkurencji się zmieniła') + '</div>' : ''}
               ${(cenaZmieniona || starsza24h) ? `<button class="chart-badge-btn" onclick="generujSugestieAI(${p.id}, this, true)">${tpAuto('↻ Wygeneruj od nowa')}</button>` : ''}`
            : `<button class="chart-badge-btn" onclick="generujSugestieAI(${p.id}, this)">${t('btn_generate_ai')}</button>`;

        const rekomendacjaHtml = p.rekomendacja
            ? `<div class="strategy-badge" style="white-space: normal; max-width: 260px;"><span class="strategy-icon">🤖</span><span>${tpAuto(p.rekomendacja)}</span></div>`
            : `<span style="color: #64748b; font-size: 12px;">${t('no_suggestion')}</span>`;

        return `
            <tr>
                <td><input type="checkbox" class="prod-checkbox" value="${p.id}" onchange="aktualizujPasekMasowy()"></td>
                <td>
                    <strong>${p.nazwa}</strong>
                    <button class="chart-badge-btn" onclick="pokazWykresHistorii(${p.id}, '${p.nazwa}', ${p.twoja_cena}, ${p.cena_konkurencji || 0}, '${symbol}', ${floorPrice})">${t('btn_compare')}</button>
                    <button class="chart-badge-btn" onclick="pokazLogZmian(${p.id}, '${p.nazwa}')">${t('btn_log')}</button>
                    <button class="chart-badge-btn" style="color:#f87171;" onclick="usunProdukt(${p.id}, '${p.nazwa.replace(/'/g, "\\'")}')">🗑️ ${t('btn_delete_product')}</button>
                </td>
                <td>
                    <code>${p.ean || '-'}</code>
                    <div class="price-floor">
                        Floor Price: <strong>${formatCena(floorPrice, symbol)}</strong> (${procentFloor}%)
                        <button onclick="edytujFloorPriceProduktu(${p.id}, ${procentFloor})" style="background:none; border:none; color:#818cf8; cursor:pointer; padding:0; margin-left:4px; font-size:11px;" title="${tpAuto('Zmień procent Floor Price dla TEGO produktu')}">✏️</button>
                    </div>
                </td>
                <td><span class="price-main">${formatCena(p.twoja_cena, symbol)}</span></td>
                <td>
                    <div style="display:flex; flex-direction:column; gap:4px; align-items:flex-start;">
                        ${p.cena_konkurencji
                            ? `<div><a href="${p.url_konkurencja || '#'}" target="_blank" class="price-comp">${formatCena(p.cena_konkurencji, symbol)} ↗</a>
                               <button class="chart-badge-btn" onclick="pobierzCeneKonkurencji(${p.id}, this)">🔄</button></div>`
                            : p.url_konkurencja
                                ? `<button class="chart-badge-btn" onclick="pobierzCeneKonkurencji(${p.id}, this)">🔍 ${t('fetch_price')}</button>`
                                : `<button class="chart-badge-btn" onclick="ustawLinkKonkurencji(${p.id})">➕ ${t('add_link')}</button>
                                   <button class="chart-badge-btn" onclick="znajdzKonkurencjeAutomatycznie(${p.id}, this)">🌐 ${t('find_automatically')}</button>`
                        }
                        ${(() => {
                            const podw = sugestiaPodwyzkiKlient(p.twoja_cena, p.cena_konkurencji, floorPrice);
                            const brak = p.dostepnosc_konkurencji === 'niedostepny' ? `<div style="font-size:11px; color:#fbbf24;">${tpAuto('🚫 Konkurent nie ma towaru')}</div>` : '';
                            const pod = podw ? `<div style="font-size:11px; color:#34d399; max-width:200px;" title="${tpAuto('Jesteś tańszy od rynku - możesz podnieść cenę i nadal być pierwszy.')}">💡 ${tpAuto('Możesz podnieść do')} <strong>${podw.cel.toFixed(2)} ${symbol}</strong> (+${podw.pct}%)</div>` : '';
                            return brak + pod;
                        })()}
                        <span onclick="zmienKrajProduktu(${p.id}, '${p.kraj || ''}')" style="font-size:11px; color:#64748b; cursor:pointer; text-decoration:underline dotted;">🌍 ${t('country_label')}: ${p.kraj ? p.kraj.toUpperCase() : t('country_auto')}</span>
                    </div>
                </td>
                <td>${sugestiaHtml}</td>
                <td>${rekomendacjaHtml}</td>
                <td>
                    <div class="action-container" style="flex-wrap: wrap; row-gap: 8px;">
                        <div style="display:flex; flex-direction:column; align-items:center; gap:3px;">
                            <label class="switch" title="${t('switch_auto_pricing_tip')}">
                                <input type="checkbox" ${p.auto_pricing ? 'checked' : ''} onchange="toggleProductAuto(${p.id}, this)">
                                <span class="slider"></span>
                            </label>
                            <span style="font-size:10px; color:#64748b; font-weight:600; white-space:nowrap;">${t('switch_auto_pricing_label')}</span>
                        </div>
                        ${maSugestie ? `<button class="btn-success" title="${t('btn_change_to_tip')}" onclick="akceptujCenu(${p.id})">${t('btn_change_to')} ${formatCena(p.sugerowana_cena, symbol)}</button>` : ''}
                    </div>
                </td>
            </tr>
        `;
    }).join('');
}

// ============== WYKRES PORÓWNAWCZY ==============
// Lekki, samodzielny plugin Chart.js (bez dodatkowej biblioteki) - dopisuje
// wartość liczbową nad każdym słupkiem, żeby nie trzeba było czytać jej z osi.
const pluginEtykietWartosci = {
    id: 'etykietyWartosci',
    afterDatasetsDraw(chart) {
        const { ctx } = chart;
        chart.data.datasets.forEach((dataset, i) => {
            const meta = chart.getDatasetMeta(i);
            meta.data.forEach((bar, index) => {
                const wartosc = dataset.data[index];
                if (wartosc === null || wartosc === undefined) return;
                ctx.save();
                ctx.fillStyle = '#f8fafc';
                ctx.font = '700 13px Segoe UI, sans-serif';
                ctx.textAlign = 'center';
                ctx.fillText(`${wartosc.toFixed(2)} ${dataset.jednostka || ''}`, bar.x, bar.y - 8);
                ctx.restore();
            });
        });
    }
};

// Rysuje poziomą, przerywaną linię na poziomie Floor Price - żeby od razu
// było widać, czy porównywane ceny są bezpiecznie powyżej minimalnej marży.
const pluginLiniiFloorPrice = {
    id: 'liniaFloorPrice',
    afterDatasetsDraw(chart) {
        const floorPrice = chart.config._floorPrice;
        if (!floorPrice || floorPrice <= 0) return;
        const { ctx, scales } = chart;
        const y = scales.y.getPixelForValue(floorPrice);
        if (y < scales.y.top || y > scales.y.bottom) return; // poza widocznym zakresem osi
        ctx.save();
        ctx.strokeStyle = '#f87171';
        ctx.setLineDash([6, 4]);
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(scales.x.left, y);
        ctx.lineTo(scales.x.right, y);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = '#f87171';
        ctx.font = '700 11px Segoe UI, sans-serif';
        ctx.textAlign = 'left';
        ctx.fillText(`Floor Price: ${floorPrice.toFixed(2)}`, scales.x.left + 6, y - 6);
        ctx.restore();
    }
};

let stanWykresu = { id: null, nazwa: '', cenaBazowa: 0, cenaKonk: 0, symbol: '', floor: 0, dni: 30 };

function pokazWykresHistorii(productId, nazwaProduktu, cenaBazowa, cenaKonkurencjiRef, symbol, floorPrice) {
    const modal = document.getElementById('historyModal');
    const modalTitle = document.getElementById('modalTitle');
    if (!modal) return;

    modalTitle.innerText = tpAuto(`📊 Porównanie cen: ${nazwaProduktu}`);
    modal.style.display = 'flex';
    stanWykresu = { id: productId, nazwa: nazwaProduktu, cenaBazowa, cenaKonk: cenaKonkurencjiRef, symbol, floor: parseFloat(floorPrice) || 0, dni: stanWykresu.dni || 30 };

    // Krótkie podsumowanie tekstowe nad wykresem - procentowa różnica jest
    // dla oka szybsza do przeczytania niż porównywanie wysokości słupków.
    const podsumowanieEl = document.getElementById('podsumowaniePorownania');
    if (podsumowanieEl) {
        if (cenaKonkurencjiRef > 0) {
            const roznica = ((cenaBazowa - cenaKonkurencjiRef) / cenaKonkurencjiRef) * 100;
            const tekst = roznica > 0.5
                ? tpAuto(`Twoja cena jest o <strong style="color:#f87171;">${roznica.toFixed(1)}% wyższa</strong> niż konkurencja`)
                : roznica < -0.5
                    ? tpAuto(`Twoja cena jest o <strong style="color:#34d399;">${Math.abs(roznica).toFixed(1)}% niższa</strong> niż konkurencja`)
                    : tpAuto(`Twoja cena jest <strong style="color:#94a3b8;">praktycznie taka sama</strong> jak u konkurencji`);
            podsumowanieEl.innerHTML = tekst;
        } else {
            podsumowanieEl.innerHTML = tpAuto(`<span style="color:#94a3b8;">Brak znanej ceny konkurencji do porównania.</span>`);
        }
    }
    przelaczOkresWykresu(stanWykresu.dni);
}

function formatDatyWykresu(ms, dni) {
    const d = new Date(ms);
    const lang = window.aktualnyJezyk || 'pl';
    const loc = { pl: 'pl-PL', en: 'en-GB', es: 'es-ES', de: 'de-DE', fr: 'fr-FR' }[lang] || 'pl-PL';
    return d.toLocaleDateString(loc, dni > 120 ? { month: 'short', year: '2-digit' } : { day: 'numeric', month: 'short' });
}

// Wykres trendu: cena konkurencji i Twoja cena w czasie (30 / 90 / 365 dni) + linia Floor Price.
async function przelaczOkresWykresu(dni) {
    stanWykresu.dni = dni;
    document.querySelectorAll('#okresWykresu button').forEach(b => {
        const aktywny = Number(b.dataset.dni) === dni;
        b.style.background = aktywny ? '#4f46e5' : '';
        b.style.color = aktywny ? '#fff' : '';
    });
    const statEl = document.getElementById('statystykiWykresu');
    if (statEl) statEl.innerHTML = '<div class="spinner"></div>';
    const id = stanWykresu.id;
    const dane = await apiFetch(`/historia-wykres/${id}?dni=${dni}`);
    if (id !== stanWykresu.id) return; // użytkownik zdążył otworzyć inny produkt
    if (chartInstance) { chartInstance.destroy(); chartInstance = null; }
    const ctx = document.getElementById('priceHistoryChart').getContext('2d');
    if (!dane || !dane.success) {
        if (statEl) statEl.innerText = (dane && dane.error) || '';
        return;
    }
    const sym = stanWykresu.symbol;
    const zbiory = [];
    if (dane.konkurencja.length) zbiory.push({ label: tpAuto('Konkurencja'), data: dane.konkurencja.map(p => ({ x: p.t, y: p.v })), borderColor: '#d97706', backgroundColor: '#d97706', tension: 0.15, pointRadius: dane.konkurencja.length > 40 ? 0 : 3, borderWidth: 2, stepped: false });
    if (dane.wlasna.length) zbiory.push({ label: tpAuto('Twoja cena'), data: dane.wlasna.map(p => ({ x: p.t, y: p.v })), borderColor: '#818cf8', backgroundColor: '#818cf8', stepped: 'after', pointRadius: dane.wlasna.length > 40 ? 0 : 3, borderWidth: 2 });
    chartInstance = new Chart(ctx, {
        type: 'line',
        data: { datasets: zbiory },
        options: {
            parsing: false,
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'nearest', axis: 'x', intersect: false },
            plugins: {
                legend: { labels: { color: '#cbd5e1' } },
                tooltip: { callbacks: {
                    title: (items) => items.length ? new Date(items[0].parsed.x).toLocaleString() : '',
                    label: (item) => `${item.dataset.label}: ${item.parsed.y.toFixed(2)} ${sym}`
                } }
            },
            scales: {
                x: { type: 'linear', min: dane.od, max: dane.do, ticks: { color: '#94a3b8', maxTicksLimit: 7, callback: (v) => formatDatyWykresu(v, dni) }, grid: { color: '#1e293b' } },
                y: { ticks: { color: '#94a3b8' }, grid: { color: '#1e293b' }, suggestedMin: stanWykresu.floor > 0 ? stanWykresu.floor * 0.95 : undefined }
            }
        },
        plugins: [pluginLiniiFloorPrice]
    });
    chartInstance.config._floorPrice = stanWykresu.floor;
    chartInstance.update();

    if (statEl) {
        const st = dane.statystyki;
        statEl.innerText = st
            ? `${tpAuto('Konkurencja w tym okresie')}: min ${st.min.toFixed(2)} · max ${st.max.toFixed(2)} · ${tpAuto('średnio')} ${st.srednia.toFixed(2)} ${sym} · ${tpAuto('zmiana')} ${st.zmianaPct >= 0 ? '+' : ''}${st.zmianaPct.toFixed(1)}%`
            : tpAuto('Brak zapisanych notowań konkurencji w tym okresie - historia zbiera się przy każdym odświeżeniu ceny.');
    }
}

// Sugestia podwyżki (dynamic pricing) - ta sama logika co sugestiaPodwyzki() na serwerze.
function sugestiaPodwyzkiKlient(twoja, konk, floor) {
    twoja = parseFloat(twoja); konk = parseFloat(konk); floor = parseFloat(floor) || 0;
    if (!(twoja > 0) || !(konk > 0)) return null;
    const luka = ((konk - twoja) / konk) * 100;
    if (luka < 3) return null;
    let cel = Math.min(konk * 0.99, twoja * 1.25);
    if (cel < floor) cel = floor;
    cel = Math.round(cel * 100) / 100;
    if (cel <= twoja * 1.005) return null;
    return { cel, pct: Math.round(((cel / twoja) - 1) * 1000) / 10, luka: Math.round(luka * 10) / 10 };
}

// ============== ALERTY, EKSPORT, FEED XML, KLUCZ API ==============
async function wczytajAlerty() {
    if (!document.getElementById('alertSpadekPct')) return;
    const d = await apiFetch('/alerty/ustawienia');
    if (!d || !d.success) return;
    document.getElementById('alertEmail').checked = !!d.alert_email;
    document.getElementById('alertEmail').disabled = !d.email_dostepny;
    document.getElementById('alertDostepnosc').checked = !!d.alert_dostepnosc;
    document.getElementById('alertWzrost').checked = !!d.alert_wzrost;
    document.getElementById('alertSpadekPct').value = d.alert_spadek_pct;
    document.getElementById('alertWebhook').value = d.alert_webhook_url || '';
}

async function zapiszAlerty() {
    const d = await apiFetch('/alerty/ustawienia', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            alert_email: document.getElementById('alertEmail').checked,
            alert_dostepnosc: document.getElementById('alertDostepnosc').checked,
            alert_wzrost: document.getElementById('alertWzrost').checked,
            alert_spadek_pct: parseFloat(document.getElementById('alertSpadekPct').value),
            alert_webhook_url: document.getElementById('alertWebhook').value.trim()
        })
    });
    if (d && d.success) pokazToast(tpAuto('Ustawienia alertów zapisane.'), 'success');
    else pokazToast((d && d.error) || tpAuto('Błąd zapisu.'), 'error');
}

async function testujAlert() {
    const d = await apiFetch('/alerty/test', { method: 'POST' });
    if (d && d.success) {
        pokazToast(tpAuto('Wysłano testowy alert - sprawdź powiadomienia, e-mail i webhook.'), 'success');
        if (typeof pobierzPowiadomienia === 'function') pobierzPowiadomienia();
    } else pokazToast((d && d.error) || tpAuto('Błąd zapisu.'), 'error');
}

function pobierzPlikZSerwera(sciezka) {
    // ciasteczko sesji idzie razem z nawigacją, a Content-Disposition wymusza pobranie pliku
    window.location.href = sciezka;
}

async function importujFeedXml(inputEl) {
    const plik = inputEl.files?.[0];
    if (!plik) return;
    const xml = await plik.text();
    inputEl.value = '';
    const d = await apiFetch('/produkty/import-feed', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ xml })
    });
    if (d && d.success) {
        pokazToast(d.pominieto > 0
            ? `Zaimportowano ${d.zaimportowano} nowych, zaktualizowano ${d.zaktualizowano} istniejących (pominięto ${d.pominieto} - brak nazwy/ceny albo limit planu).`
            : `Zaimportowano ${d.zaimportowano} nowych, zaktualizowano ${d.zaktualizowano} istniejących.`, 'success');
        if (typeof pobierzDane === 'function') pobierzDane();
    } else {
        pokazToast((d && d.error) || tpAuto('Błąd importu CSV.'), 'error');
    }
}

async function wczytajKluczApi() {
    const el = document.getElementById('kluczApiStatus');
    if (!el) return;
    const d = await apiFetch('/klucz-api');
    el.innerText = d && d.ma_klucz ? `${tpAuto('Aktywny klucz')}: ${d.podglad}` : tpAuto('Brak klucza API.');
}

async function generujKluczApi() {
    const d = await apiFetch('/klucz-api', { method: 'POST' });
    const el = document.getElementById('kluczApiStatus');
    if (d && d.success && el) {
        el.innerText = `${tpAuto('Twój nowy klucz (pokazany tylko raz - skopiuj go teraz)')}: ${d.klucz}`;
    } else pokazToast((d && d.error) || tpAuto('Błąd zapisu.'), 'error');
}

async function usunKluczApi() {
    potwierdz(tpAuto('Usunąć klucz API? Integracje, które go używają, przestaną działać.'), async () => {
        const d = await apiFetch('/klucz-api', { method: 'DELETE' });
        if (d && d.success) wczytajKluczApi();
    });
}

document.addEventListener('DOMContentLoaded', () => { wczytajAlerty(); wczytajKluczApi(); });

// ============== LOG ZMIAN CENY ==============
async function pokazLogZmian(productId, nazwaProduktu) {
    const modal = document.getElementById('logModal');
    const title = document.getElementById('logModalTitle');
    const tbody = document.getElementById('logModalTbody');
    if (!modal) return;

    title.innerText = `🧾 Historia zmian ceny: ${nazwaProduktu}`;
    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; padding: 20px;"><div class="spinner"></div></td></tr>`;
    modal.style.display = 'flex';

    const dane = await apiFetch(`/historia-cen/${productId}`);
    if (!dane || dane.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" style="text-align:center; color:#94a3b8; padding: 20px;">Brak zapisanych zmian dla tego produktu.</td></tr>`;
        return;
    }

    tbody.innerHTML = dane.map(w => `
        <tr>
            <td>${w.data}</td>
            <td>${w.stara_cena}</td>
            <td>${w.nowa_cena}</td>
            <td>${w.zrodlo}</td>
        </tr>
    `).join('');
}

const closeHistoryModal = () => { const m = document.getElementById('historyModal'); if (m) m.style.display = 'none'; };
window.onclick = (e) => {
    if (e.target === document.getElementById('historyModal')) closeHistoryModal();
    if (e.target === document.getElementById('logModal')) document.getElementById('logModal').style.display = 'none';
    if (e.target === document.getElementById('confirmModal')) zamknijPotwierdzenie();
    if (e.target === document.getElementById('podgladZatwierdzeniaModal')) document.getElementById('podgladZatwierdzeniaModal').style.display = 'none';
};

// ============== FILTROWANIE ==============
function zmienFiltr(typ, btn) {
    document.querySelectorAll('.filter-tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');
    aktualnyFiltr = typ;
    aktualnaStrona = 1;
    filtrujProdukty();
}

function filtrujProdukty() {
    const query = document.getElementById('searchInput')?.value.toLowerCase() || '';
    renderujTabele(globalnyKatalog.filter(p => {
        if (!p.nazwa.toLowerCase().includes(query) && !(p.ean || '').toLowerCase().includes(query)) return false;
        if (aktualnyFiltr === 'uwaga') {
            const procentFloor = (p.floor_price_procent !== null && p.floor_price_procent !== undefined) ? p.floor_price_procent : globalnyProcentFloorPrice;
            return p.sugerowana_cena && parseFloat(p.sugerowana_cena) < (p.twoja_cena * (procentFloor / 100));
        }
        if (aktualnyFiltr === 'brak-sugestii') return !p.sugerowana_cena;
        return true;
    }));
}

// ============== ZAZNACZANIE / AKCJE MASOWE ==============
function zaznaczWszystkie(master) {
    document.querySelectorAll('.prod-checkbox').forEach(cb => cb.checked = master.checked);
    aktualizujPasekMasowy();
}

function aktualizujPasekMasowy() {
    const zaznaczone = document.querySelectorAll('.prod-checkbox:checked');
    const batchBar = document.getElementById('batchBar');
    const selectedCount = document.getElementById('selectedCount');

    if (selectedCount) selectedCount.innerText = `${t('selected_label')} ${zaznaczone.length} ${t('products_label')}`;
    if (batchBar) batchBar.style.display = zaznaczone.length > 0 ? 'flex' : 'none';
}

// Przełącznik Auto-pricing PRZY POJEDYNCZYM produkcie - zapisuje realnie do
// bazy (wcześniej to było tylko console.log, bez żadnego efektu).
async function toggleProductAuto(id, el) {
    const checked = el.checked;
    const data = await apiFetch(`/produkty/${id}/auto`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ wlacz: checked })
    });
    if (data?.success) {
        const p = globalnyKatalog.find(pr => pr.id === id);
        if (p) p.auto_pricing = checked ? 1 : 0;
    } else {
        el.checked = !checked; // cofnij wizualnie, jeśli zapis się nie udał
        pokazToast('Nie udało się zapisać zmiany Auto-pricing.', 'error');
    }
}

// Zbiorcze włączenie Auto-pricingu dla zaznaczonych produktów - teraz
// realnie zapisuje do bazy zamiast pokazywać sam toast.
async function masowoWlaczAuto() {
    const zaznaczoneId = [...document.querySelectorAll('.prod-checkbox:checked')].map(cb => parseInt(cb.value, 10));
    if (zaznaczoneId.length === 0) { pokazToast(t('select_products_first'), 'error'); return; }

    const data = await apiFetch('/produkty/auto-wsadowo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids: zaznaczoneId, wlacz: true })
    });

    if (data?.success) {
        pokazToast(`Włączono Auto-pricing dla ${data.zaktualizowano} produktów.`, 'success');
        pobierzDane();
    } else {
        pokazToast(data?.error || 'Błąd włączania Auto-pricing.', 'error');
    }
}

// Usunięcie POJEDYNCZEGO produktu z katalogu (przycisk 🗑️ w wierszu) - z
// potwierdzeniem, bo to nieodwracalne (kasuje też historię cen tego produktu).
function usunProdukt(id, nazwa) {
    potwierdz(t('confirm_delete_product').replace('{nazwa}', nazwa), async () => {
        const data = await apiFetch(`/produkty/${id}`, { method: 'DELETE' });
        if (data?.success) {
            pokazToast(t('product_deleted_success'), 'success');
            pobierzDane();
        } else {
            pokazToast(data?.error || t('ai_error'), 'error');
        }
    });
}

// Zbiorcze usunięcie zaznaczonych produktów (pasek akcji masowych) - jedno
// zapytanie do serwera zamiast N osobnych DELETE-ów, żeby nie zalewać API
// dziesiątkami równoległych requestów przy zaznaczeniu np. całej strony.
function masowoUsunProdukty() {
    const zaznaczoneId = [...document.querySelectorAll('.prod-checkbox:checked')].map(cb => parseInt(cb.value, 10));
    if (zaznaczoneId.length === 0) { pokazToast(t('select_products_first'), 'error'); return; }

    potwierdz(t('confirm_delete_products_batch').replace('{n}', zaznaczoneId.length), async () => {
        const data = await apiFetch('/produkty/usun-wsadowo', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ids: zaznaczoneId })
        });
        if (data?.success) {
            pokazToast(t('products_deleted_batch_success').replace('{n}', data.usunieto), 'success');
            pobierzDane();
        } else {
            pokazToast(data?.error || t('ai_error'), 'error');
        }
    });
}

// Zbiorcze zatwierdzenie sugerowanych cen AI dla zaznaczonych produktów -
// teraz realnie wywołuje akceptację (i wysyłkę do sklepu) dla każdego
// zaznaczonego produktu, który ma sugestię AI. Wcześniej to był tylko toast.
async function masowoZatwierdzCeny() {
    const zaznaczoneId = [...document.querySelectorAll('.prod-checkbox:checked')].map(cb => parseInt(cb.value, 10));
    if (zaznaczoneId.length === 0) { pokazToast(t('select_products_first'), 'error'); return; }

    const zSugestia = zaznaczoneId
        .map(id => globalnyKatalog.find(pr => pr.id === id))
        .filter(p => p && p.sugerowana_cena);
    if (zSugestia.length === 0) { pokazToast('Żaden z zaznaczonych produktów nie ma sugestii AI do zatwierdzenia.', 'error'); return; }

    pokazPodgladZatwierdzenia(zSugestia);
}

// Pokazuje tabelę "stara cena -> nowa cena" dla każdego produktu, zanim
// cokolwiek zostanie faktycznie zmienione/wysłane do sklepu - zmiany masowe
// są nieodwracalne bez ręcznego cofania, więc warto je zobaczyć przed kliknięciem.
function pokazPodgladZatwierdzenia(produkty) {
    const tbody = document.getElementById('podgladZatwierdzeniaTbody');
    if (tbody) {
        tbody.innerHTML = produkty.map(p => {
            const symbol = symbolProduktu(p);
            const stara = parseFloat(p.twoja_cena);
            const nowa = parseFloat(p.sugerowana_cena);
            const zmianaProcent = stara > 0 ? ((nowa - stara) / stara) * 100 : 0;
            const kolorZmiany = zmianaProcent < 0 ? '#f87171' : zmianaProcent > 0 ? '#34d399' : '#94a3b8';
            const strzalka = zmianaProcent < 0 ? '▼' : zmianaProcent > 0 ? '▲' : '–';
            const procentFloor = (p.floor_price_procent !== null && p.floor_price_procent !== undefined) ? p.floor_price_procent : globalnyProcentFloorPrice;
            const ponizejFloor = nowa < stara * (procentFloor / 100);
            return `
                <tr>
                    <td><strong>${p.nazwa}</strong>${ponizejFloor ? '<div style="color:#f87171; font-size:11px; margin-top:2px;">' + tpAuto('⚠️ poniżej Floor Price') + '</div>' : ''}</td>
                    <td>${stara.toFixed(2)} ${symbol}</td>
                    <td><strong>${nowa.toFixed(2)} ${symbol}</strong></td>
                    <td style="color:${kolorZmiany}; font-weight:600;">${strzalka} ${Math.abs(zmianaProcent).toFixed(1)}%</td>
                </tr>
            `;
        }).join('');
    }

    const modal = document.getElementById('podgladZatwierdzeniaModal');
    if (modal) modal.style.display = 'flex';

    const btn = document.getElementById('podgladZatwierdzeniaBtn');
    if (btn) {
        const nowyBtn = btn.cloneNode(true);
        btn.parentNode.replaceChild(nowyBtn, btn);
        nowyBtn.innerText = tpAuto(`Zastosuj zaznaczone (${produkty.length})`);
        nowyBtn.addEventListener('click', async () => {
            if (modal) modal.style.display = 'none';
            let udane = 0, nieudane = 0;
            for (const p of produkty) {
                const wynik = await apiFetch(`/globalne-produkty/akceptuj/${p.id}`, { method: 'POST' });
                if (wynik?.success) udane++; else nieudane++;
            }
            pokazToast(`Zatwierdzono ${udane} cen${nieudane > 0 ? `, ${nieudane} nie powiodło się` : ''}.`, nieudane > 0 ? 'error' : 'success');
            pobierzDane();
        });
    }
}

// ============== EKSPORT CSV ==============
function eksportujCSV() {
    if (!globalnyKatalog.length) { pokazToast('Brak danych do wyeksportowania.', 'error'); return; }

    const naglowki = ['ID', 'Nazwa', 'EAN', 'Waluta', 'Twoja cena', 'Cena konkurencji', 'Sugerowana cena'];
    const wiersze = globalnyKatalog.map(p => [p.id, p.nazwa, p.ean, p.waluta, p.twoja_cena, p.cena_konkurencji, p.sugerowana_cena]);
    const csv = [naglowki, ...wiersze].map(w => w.map(pole => `"${String(pole).replace(/"/g, '""')}"`).join(',')).join('\n');

    const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `produkty_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    pokazToast('Wyeksportowano dane do pliku CSV.', 'success');
}

// Uniwersalny import CSV - działa niezależnie od platformy sklepu. Parsujemy
// plik PO STRONIE PRZEGLĄDARKI (prostszy, bezpieczniejszy niż wysyłanie
// surowego pliku na serwer) i wysyłamy gotową tablicę obiektów. Prosty
// parser - nie obsługuje przecinków wewnątrz pól w cudzysłowie (rzadki
// przypadek dla nazw produktów), wystarczający dla typowego eksportu z Excela.
// Pełny parser CSV (RFC 4180): pola w cudzysłowach z przecinkami i nowymi liniami
// ("Nike, Air Max", "$1,299.99"), podwojone cudzysłowy, BOM oraz automatyczne
// rozpoznanie separatora (przecinek, średnik lub tabulator - eksporty z Excela
// w PL i DE używają średnika). Wcześniej było tu zwykłe split(','), które
// przesuwało kolumny w każdym pliku z przecinkiem w nazwie lub cenie.
function parsujCSV(tekst) {
    if (tekst.charCodeAt(0) === 0xFEFF) tekst = tekst.slice(1);
    const pierwszaLinia = tekst.split(/\r?\n/, 1)[0] || '';
    const licz = (znak) => (pierwszaLinia.match(new RegExp(znak === '\t' ? '\\t' : '\\' + znak, 'g')) || []).length;
    const kandydaci = [',', ';', '\t'];
    const sep = kandydaci.reduce((a, b) => licz(b) > licz(a) ? b : a, ',');

    const wiersze = [];
    let pole = '', wiersz = [], wCudzyslowie = false;
    for (let i = 0; i < tekst.length; i++) {
        const c = tekst[i];
        if (wCudzyslowie) {
            if (c === '"') {
                if (tekst[i + 1] === '"') { pole += '"'; i++; } else { wCudzyslowie = false; }
            } else { pole += c; }
        } else if (c === '"') {
            wCudzyslowie = true;
        } else if (c === sep) {
            wiersz.push(pole); pole = '';
        } else if (c === '\n' || c === '\r') {
            if (c === '\r' && tekst[i + 1] === '\n') i++;
            wiersz.push(pole); pole = '';
            if (wiersz.some(v => v.trim() !== '')) wiersze.push(wiersz);
            wiersz = [];
        } else { pole += c; }
    }
    wiersz.push(pole);
    if (wiersz.some(v => v.trim() !== '')) wiersze.push(wiersz);
    return wiersze;
}

// Nazwy kolumn używane w eksportach Shopify/WooCommerce/Google Merchant (EN)
// oraz własne polskie - mapowane na pola, których oczekuje serwer.
const ALIASY_KOLUMN_CSV = {
    nazwa: ['nazwa', 'name', 'title', 'product name', 'product title', 'product'],
    ean: ['ean', 'gtin', 'upc', 'barcode', 'variant barcode', 'isbn'],
    mpn: ['mpn', 'sku', 'variant sku', 'manufacturer part number'],
    twoja_cena: ['twoja_cena', 'cena', 'price', 'your price', 'regular price', 'variant price'],
    cena_konkurencji: ['cena_konkurencji', 'competitor price', 'competitor_price'],
    url_konkurencja: ['url_konkurencja', 'competitor url', 'competitor_url', 'competitor link'],
    waluta: ['waluta', 'currency', 'price currency']
};

async function importujCSV(inputEl) {
    const plik = inputEl.files?.[0];
    if (!plik) return;

    const tekst = await plik.text();
    const tabela = parsujCSV(tekst);
    if (tabela.length < 2) { pokazToast('Plik CSV jest pusty albo zawiera tylko nagłówek.', 'error'); inputEl.value = ''; return; }

    const naglowki = tabela[0].map(h => h.trim().toLowerCase());
    const indeksy = {};
    for (const [pole, aliasy] of Object.entries(ALIASY_KOLUMN_CSV)) {
        const idx = naglowki.findIndex(h => aliasy.includes(h));
        if (idx !== -1) indeksy[pole] = idx;
    }
    if (indeksy.nazwa === undefined || indeksy.twoja_cena === undefined) {
        pokazToast('Brak wymaganych kolumn w pliku CSV: nazwa (name/title) i cena (price/twoja_cena).', 'error');
        inputEl.value = '';
        return;
    }
    const produkty = tabela.slice(1).map(wartosci => {
        const wiersz = {};
        for (const [pole, idx] of Object.entries(indeksy)) wiersz[pole] = (wartosci[idx] || '').trim();
        return wiersz;
    });

    const data = await apiFetch('/produkty/import-csv', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ produkty })
    });

    inputEl.value = ''; // reset, żeby ten sam plik dało się wgrać ponownie, gdyby zaszła taka potrzeba
    if (data?.success) {
        pokazToast(`Zaimportowano ${data.zaimportowano} nowych, zaktualizowano ${data.zaktualizowano} istniejących${data.pominieto > 0 ? ` (pominięto ${data.pominieto} - brak nazwy/ceny albo limit planu)` : ''}.`, 'success');
        pobierzDane();
    } else {
        pokazToast(data?.error || 'Błąd importu CSV.', 'error');
    }
}

// ============== KONFIGURACJA / IMPORT ==============
async function importOferty() {
    if (window.jestDemo) {
        // Świadome ograniczenie: konto DEMO jest tymczasowe (znika po
        // zamknięciu przeglądarki) i ma już gotowe, przykładowe dane do
        // przetestowania reszty aplikacji - podłączenie PRAWDZIWEGO sklepu
        // (z realnymi kluczami API) na takim koncie byłoby mylące, bo
        // połączenie i tak zniknęłoby razem z sesją, a w międzyczasie
        // realnie wysyłalibyśmy zmiany cen do czyjegoś prawdziwego sklepu.
        pokazToast(t('demo_config_unavailable'), 'info');
        return;
    }
    const platforma = document.getElementById('platformaSklepu')?.value || 'woocommerce';
    if (platforma === 'csv') {
        pokazToast('Tryb "Inny system (CSV)" nie wymaga zapisu tutaj - użyj przycisków importu/eksportu CSV w zakładce Synchronizacja.', 'info');
        return;
    }

    const storeUrl = document.getElementById('storeUrl')?.value;
    const consumerKey = document.getElementById('consumerKey')?.value;
    const consumerSecret = document.getElementById('consumerSecret')?.value;
    const brakDanych = platforma === 'shopify' ? (!storeUrl || !consumerSecret) : (!storeUrl || !consumerKey || !consumerSecret);
    if (brakDanych) { pokazToast(t('woo_missing_fields'), 'error'); return; }

    const btn = document.getElementById('btn-sync');
    if (btn) { btn.disabled = true; btn.innerText = t('connecting'); }

    const stawkaVatEl = document.getElementById('stawkaVat');
    const stawkaVatWartosc = (stawkaVatEl && stawkaVatEl.value !== '') ? parseFloat(stawkaVatEl.value) : null;

    const data = await apiFetch('/import-oferty', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            platforma,
            storeUrl,
            consumerKey,
            consumerSecret,
            waluta: document.getElementById('currency')?.value,
            rynek: document.getElementById('marketScope')?.value,
            autoRepriceTime: document.getElementById('autoRepriceTime')?.value,
            dailyAutoSync: document.getElementById('dailyAutoSyncToggle')?.checked,
            globalAutoPricing: document.getElementById('globalAutoPricing')?.checked,
            // Puste pole "Stawka VAT" = "nie wiem/nie ustawiam ręcznie" - dla
            // WooCommerce pozwalamy wtedy zadziałać automatycznej detekcji.
            // Wypełnione pole = świadomy wybór użytkownika, ZAWSZE wygrywa
            // z automatyczną detekcją (patrz logika w /api/import-oferty).
            cenyZawierajaVat: document.getElementById('cenyZawierajaVat')?.checked,
            stawkaVat: stawkaVatWartosc
        })
    });

    if (btn) { btn.disabled = false; btn.innerText = t('btn_save_config'); }

    if (data?.success && data.polaczono) {
        ustawStatusPolaczenia(true);
        pokazToast(data.message, 'success');
        pobierzDane();
    } else if (data?.success && !data.polaczono) {
        ustawStatusPolaczenia(false);
        pokazToast(data.message, 'error');
    } else {
        ustawStatusPolaczenia(false);
        pokazToast(data?.error || t('ai_error'), 'error');
    }
}

async function akceptujCenu(id) {
    const data = await apiFetch(`/globalne-produkty/akceptuj/${id}`, { method: 'POST' });
    if (data?.success) {
        if (data.wyslanoDoSklepu) {
            pokazToast(`${t('price_updated')} ${data.nowaCena} - ${t('sent_to_store')}`, 'success');
        } else if (data.bladWysylki) {
            pokazToast(`${t('price_updated_locally')} ${data.nowaCena}, ${t('store_send_failed')}: ${data.bladWysylki}`, 'error');
        } else {
            pokazToast(`${t('price_updated_locally')} ${data.nowaCena} (${t('no_store_linked')})`, 'info');
        }
        pobierzDane();
    } else {
        pokazToast(data?.error || t('price_update_failed'), 'error');
    }
}

function updateCurrencySymbol() {
    pobierzDane();
}

// ============== SZYBKA SYNCHRONIZACJA I AKCJE SKLEPOWE (zakładka Synchronizacja) ==============
// Poprzednio te trzy przyciski tylko pokazywały toast - poniżej realne
// wywołania backendu.
async function uruchomPelnaSynchronizacje(btnEl) {
    if (btnEl) { btnEl.disabled = true; btnEl.innerText = tpAuto('Synchronizuję...'); }
    const data = await apiFetch('/synchronizuj', { method: 'POST' });
    if (btnEl) { btnEl.disabled = false; btnEl.innerText = `▶️ ${t('btn_run_sync')}`; }

    if (data?.success) {
        pokazToast(data.message, 'success');
        pobierzDane();
        pobierzMagazyn();
        if (document.getElementById('tabela-zamowienia')) pobierzZamowienia();
    } else {
        pokazToast(data?.error || 'Błąd synchronizacji.', 'error');
    }
}

async function optymalizujBaze(btnEl) {
    if (btnEl) { btnEl.disabled = true; }
    const data = await apiFetch('/baza/optymalizuj', { method: 'POST' });
    if (btnEl) { btnEl.disabled = false; }

    if (data?.success) pokazToast('Optymalizacja bazy danych zakończona.', 'success');
    else pokazToast(data?.error || 'Błąd optymalizacji bazy.', 'error');
}

function resetCenBazowych() {
    potwierdz(t('confirm_reset_prices'), async () => {
        const data = await apiFetch('/ceny/reset-bazowe', { method: 'POST' });
        if (data?.success) {
            pokazToast(t('reset_prices_success').replace('{n}', data.zresetowano), 'success');
            pobierzDane();
        } else {
            pokazToast(data?.error || 'Błąd przywracania cen bazowych.', 'error');
        }
    });
}

// ============== ZAMÓWIENIA ==============
async function pobierzZamowienia() {
    const tbody = document.getElementById('tabela-zamowienia');
    if (tbody) tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding: 40px;"><div class="spinner"></div></td></tr>`;

    const dane = await apiFetch('/zamowienia');
    if (!tbody) return;

    if (!dane || dane.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: #94a3b8; padding: 40px;">${t('empty_orders')}</td></tr>`;
        return;
    }

    const kolorStatusu = (status) => ({
        'Nowe': '#94a3b8', 'Opłacone': '#34d399', 'Do wysyłki': '#fbbf24',
        'Wysłane': '#60a5fa', 'Zrealizowane': '#34d399', 'Anulowane': '#f87171'
    }[status] || '#94a3b8');

    tbody.innerHTML = dane.map(z => `
        <tr>
            <td><code>${z.numer}</code></td>
            <td>${z.klient}</td>
            <td>${z.data}</td>
            <td><strong>${z.wartosc} ${getSymbol(z.waluta || walutaDomyslna())}</strong></td>
            <td>
                <select onchange="zmienStatusZamowienia(${z.id}, this.value)" style="background:#0f172a; color:${kolorStatusu(z.status)}; border:1px solid #334155; border-radius:6px; padding:6px 10px; font-weight:600; font-size:13px;">
                    ${['Nowe','Opłacone','Do wysyłki','Wysłane','Zrealizowane','Anulowane'].map(s => `<option value="${s}" ${s === z.status ? 'selected' : ''}>${tpAuto(s)}</option>`).join('')}
                </select>
            </td>
            <td><button class="btn-secondary" style="background:#dc2626;" onclick="usunZamowienie(${z.id})">${t('btn_delete')}</button></td>
        </tr>
    `).join('');
}

function otworzModalZamowienia() {
    const m = document.getElementById('addOrderModal'); if (m) m.style.display = 'flex';
}

async function dodajZamowienie() {
    const numer = document.getElementById('newOrderNumer')?.value.trim();
    const klient = document.getElementById('newOrderKlient')?.value.trim();
    const wartosc = document.getElementById('newOrderWartosc')?.value;
    const waluta = document.getElementById('newOrderWaluta')?.value;
    const status = document.getElementById('newOrderStatus')?.value;

    if (!numer || !klient || !wartosc) { pokazToast('Podaj numer, klienta i wartość zamówienia.', 'error'); return; }

    const data = await apiFetch('/zamowienia', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ numer, klient, wartosc, waluta, status })
    });

    if (data?.success) {
        document.getElementById('addOrderModal').style.display = 'none';
        ['newOrderNumer', 'newOrderKlient', 'newOrderWartosc'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
        pokazToast('Zamówienie dodane.', 'success');
        pobierzZamowienia();
    } else {
        pokazToast(data?.error || 'Błąd podczas dodawania zamówienia.', 'error');
    }
}

async function zmienStatusZamowienia(id, status) {
    const data = await apiFetch(`/zamowienia/${id}/status`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status })
    });
    if (data?.success) pokazToast(tpAuto('Status zmieniony na: {0}').replace('{0}', tpAuto(status)), 'success');
    else pokazToast('Błąd zmiany statusu.', 'error');
}

function usunZamowienie(id) {
    potwierdz('Czy na pewno chcesz usunąć to zamówienie?', async () => {
        const data = await apiFetch(`/zamowienia/${id}`, { method: 'DELETE' });
        if (data?.success) { pokazToast('Zamówienie usunięte.', 'success'); pobierzZamowienia(); }
        else pokazToast('Błąd usuwania zamówienia.', 'error');
    });
}

// ============== MAGAZYN ==============
async function pobierzMagazyn() {
    const tbody = document.getElementById('tabela-magazyn');
    if (tbody) tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding: 40px;"><div class="spinner"></div></td></tr>`;

    const dane = await apiFetch('/magazyn');
    if (!tbody) return;

    if (!dane || dane.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: #94a3b8; padding: 40px;">${t('empty_stock')}</td></tr>`;
        return;
    }

    tbody.innerHTML = dane.map(m => {
        const niskiStan = m.ilosc < 5;
        const statusHtml = niskiStan
            ? `<span style="color:#f87171;">${tpAuto('⚠️ Niski stan')}</span>`
            : `<span style="color:#34d399;">Optymalny zapas</span>`;
        return `
            <tr>
                <td><strong>${m.nazwa}</strong></td>
                <td><code>${m.sku || '-'}</code></td>
                <td>
                    <input type="number" value="${m.ilosc}" style="width:80px; padding:6px 8px; background:#0f172a; border:1px solid #334155; border-radius:6px; color:#fff;"
                           onchange="aktualizujIlosc(${m.id}, this.value)">
                    szt.
                </td>
                <td>${m.magazyn_nazwa || '-'}</td>
                <td>${statusHtml}</td>
                <td><button class="btn-secondary" style="background:#dc2626;" onclick="usunPozycjeMagazynu(${m.id})">${t('btn_delete')}</button></td>
            </tr>
        `;
    }).join('');
}

function otworzModalMagazynu() {
    const m = document.getElementById('addStockModal'); if (m) m.style.display = 'flex';
}

async function dodajPozycjeMagazynu() {
    const nazwa = document.getElementById('newStockNazwa')?.value.trim();
    const sku = document.getElementById('newStockSku')?.value.trim();
    const ilosc = document.getElementById('newStockIlosc')?.value;
    const magazyn_nazwa = document.getElementById('newStockMagazyn')?.value.trim();

    if (!nazwa || ilosc === '') { pokazToast('Podaj nazwę produktu i ilość.', 'error'); return; }

    const data = await apiFetch('/magazyn', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nazwa, sku, ilosc, magazyn_nazwa })
    });

    if (data?.success) {
        document.getElementById('addStockModal').style.display = 'none';
        ['newStockNazwa', 'newStockSku', 'newStockIlosc', 'newStockMagazyn'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
        pokazToast('Pozycja magazynowa dodana.', 'success');
        pobierzMagazyn();
    } else {
        pokazToast(data?.error || 'Błąd podczas dodawania pozycji.', 'error');
    }
}

async function aktualizujIlosc(id, ilosc) {
    const data = await apiFetch(`/magazyn/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ilosc })
    });
    if (data?.success) { pokazToast('Ilość zaktualizowana.', 'success'); pobierzMagazyn(); }
    else pokazToast('Błąd aktualizacji ilości.', 'error');
}

function usunPozycjeMagazynu(id) {
    potwierdz('Czy na pewno chcesz usunąć tę pozycję magazynową?', async () => {
        const data = await apiFetch(`/magazyn/${id}`, { method: 'DELETE' });
        if (data?.success) { pokazToast('Pozycja usunięta.', 'success'); pobierzMagazyn(); }
        else pokazToast('Błąd usuwania pozycji.', 'error');
    });
}

// ============== TRYB CENOWY (AI vs reguła) ==============
function pokazUkryjWartoscReguly() {
    const tryb = document.getElementById('trybCenowy')?.value;
    const grupa = document.getElementById('wartoscRegulyGrupa');
    if (grupa) grupa.style.display = (tryb === 'PROCENT_PONIZEJ_KONKURENCJI' || tryb === 'KWOTA_PONIZEJ_KONKURENCJI') ? 'flex' : 'none';
    const jedn = document.getElementById('wartoscRegulyJednostka');
    if (jedn) jedn.innerText = (tryb === 'KWOTA_PONIZEJ_KONKURENCJI') ? 'kwota (waluta sklepu)' : '%';
    const poleWartosci = document.getElementById('wartoscReguly');
    if (poleWartosci) poleWartosci.max = (tryb === 'KWOTA_PONIZEJ_KONKURENCJI') ? '100000' : '90';
}

async function zmienTrybCenowy() {
    pokazUkryjWartoscReguly();
    const tryb = document.getElementById('trybCenowy')?.value;
    let wartosc = parseFloat(document.getElementById('wartoscReguly')?.value) || 5;
    // Przy przejściu na stałą kwotę domyślne "5" (z trybu %) oznaczałoby 5 jednostek waluty
    // taniej - bezpieczniejszy start to 0.50; klient i tak może to zmienić.
    if (tryb === 'KWOTA_PONIZEJ_KONKURENCJI' && wartosc === 5) {
        wartosc = 0.5;
        const pole = document.getElementById('wartoscReguly');
        if (pole) pole.value = '0.5';
    }

    const data = await apiFetch('/tryb-cenowy', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ trybCenowy: tryb, wartoscReguly: wartosc })
    });

    if (data?.success) {
        const opis = tpAuto(tryb === 'AI' ? 'AI (analiza modelem językowym)' : tryb === 'DOPASUJ_KONKURENCJE' ? 'dopasowanie do ceny konkurencji' : tryb === 'KWOTA_PONIZEJ_KONKURENCJI' ? `${wartosc} poniżej konkurencji (stała kwota)` : `${wartosc}% poniżej konkurencji`);
        pokazToast(tpAuto('Tryb wyliczania cen ustawiony na: {0}.').replace('{0}', opis), 'success');
    } else {
        pokazToast(data?.error || 'Błąd zapisu trybu cenowego.', 'error');
    }
}

// Zapisz wartość procentu regulaminowo dopiero po opuszczeniu pola (nie przy
// każdym wpisanym znaku), żeby nie zasypywać backendu zapytaniami.
document.addEventListener('DOMContentLoaded', () => {
    const wartoscInput = document.getElementById('wartoscReguly');
    if (wartoscInput) wartoscInput.addEventListener('change', zmienTrybCenowy);
});

// ============== KREATOR PIERWSZEGO URUCHOMIENIA (onboarding) ==============
let onboardingAktualnyKrok = 0;
const ONBOARDING_KROKI = [
    {
        tytul: 'Witaj w PriceAI Cloud 👋',
        tresc: `<p>To narzędzie automatycznie porównuje Twoje ceny z konkurencją i podpowiada, jak je ustawić - AI generuje sugestię z uzasadnieniem, a Ty decydujesz, czy ją zatwierdzić.</p>
                <p>Ten krótki kreator pokaże Ci, jak podłączyć swój sklep WooCommerce. Zajmie to około 2 minut.</p>`
    },
    {
        tytul: 'Krok 1: Znajdź klucze API w WooCommerce',
        tresc: `<p>W panelu administracyjnym Twojego sklepu WordPress przejdź do:</p>
                <p style="background:#0f172a; padding:10px 14px; border-radius:8px; font-family:monospace; font-size:13px;">WooCommerce → Ustawienia → Zaawansowane → REST API → Dodaj klucz</p>
                <p>Nadaj uprawnienia <strong>przynajmniej "Odczyt"</strong> i kliknij "Generuj klucz". Otrzymasz dwa ciągi znaków: <strong>Consumer Key</strong> (zaczyna się od <code>ck_</code>) i <strong>Consumer Secret</strong> (zaczyna się od <code>cs_</code>).</p>
                <p style="color:#fbbf24; font-size:13px;">⚠️ Adres sklepu musi zaczynać się od <strong>https://</strong> - WooCommerce nie zaakceptuje kluczy przez zwykłe http://.</p>`
    },
    {
        tytul: 'Krok 2: Wklej dane w panelu konfiguracji',
        tresc: `<p>Po zamknięciu tego okna zobaczysz sekcję "⚙️ Konfiguracja integracji" na górze strony. Wklej tam:</p>
                <ul style="padding-left:20px; margin:8px 0;">
                    <li>Adres sklepu (np. https://twojsklep.pl)</li>
                    <li>Consumer Key</li>
                    <li>Consumer Secret</li>
                </ul>
                <p>Potem kliknij <strong>"Zapisz konfigurację i uruchom skanowanie"</strong> - Twoje produkty i stany magazynowe zaimportują się automatycznie.</p>`
    },
    {
        tytul: 'To wszystko! 🎉',
        tresc: `<p>Kraj i waluta wykrywają się same - nie musisz nic dodatkowo ustawiać.</p>
                <p>Jeśli nie masz jeszcze sklepu do podłączenia, możesz też dodać produkty ręcznie przyciskiem "Dodaj produkt" i przetestować narzędzie na nich.</p>
                <p>Powodzenia! W razie pytań kliknij 🤖 w prawym dolnym rogu - to wbudowany asystent pomocy.</p>`
    }
];

function renderujKrokOnboardingu() {
    const krok = ONBOARDING_KROKI[onboardingAktualnyKrok];
    const tytulEl = document.getElementById('onboardingTytul');
    const trescEl = document.getElementById('onboardingTresc');
    const wsteczBtn = document.getElementById('onboardingWstecz');
    const dalejBtn = document.getElementById('onboardingDalej');
    if (tytulEl) tytulEl.innerText = tpAuto(krok.tytul);
    if (trescEl) trescEl.innerHTML = tpAuto(krok.tresc);
    if (wsteczBtn) wsteczBtn.style.display = onboardingAktualnyKrok > 0 ? 'inline-block' : 'none';
    if (dalejBtn) dalejBtn.innerText = (onboardingAktualnyKrok === ONBOARDING_KROKI.length - 1) ? tpAuto('Zacznij →') : tpAuto('Dalej →');
}

function onboardingKrok(kierunek) {
    onboardingAktualnyKrok += kierunek;
    if (onboardingAktualnyKrok >= ONBOARDING_KROKI.length) {
        zakonczOnboarding();
        return;
    }
    if (onboardingAktualnyKrok < 0) onboardingAktualnyKrok = 0;
    renderujKrokOnboardingu();
}

function pomijOnboarding() {
    zakonczOnboarding();
}

async function zakonczOnboarding() {
    const modal = document.getElementById('onboardingModal');
    if (modal) modal.style.display = 'none';
    await apiFetch('/onboarding/zakoncz', { method: 'POST' });
}

function otworzOnboardingJesliPotrzebny(dane) {
    if (dane.demo) return; // gościom DEMO nie pokazujemy - i tak mają przykładowe dane od razu
    if (dane.onboarding_zakonczony) return;
    if (dane.liczba_produktow > 0) return; // ma już produkty - nie jest to pierwsze uruchomienie
    onboardingAktualnyKrok = 0;
    renderujKrokOnboardingu();
    const modal = document.getElementById('onboardingModal');
    if (modal) modal.style.display = 'flex';
}

// Panel "Konfiguracja integracji" jest spory (adres sklepu, klucze, VAT,
// tryb cenowy, Floor Price, harmonogram) - świetny do wypełnienia PRZY
// PIERWSZYM połączeniu sklepu, ale niepotrzebnie zajmuje miejsce i sprawia
// wrażenie "ciężkiego" narzędzia, gdy ktoś, kto już wszystko skonfigurował,
// loguje się po prostu sprawdzić swoje produkty. Domyślnie ZWINIĘTY dla
// takiej osoby (ma już produkty - ten sam sygnał co przy onboardingu),
// domyślnie ROZWINIĘTY dla kogoś, kto jeszcze nic nie skonfigurował i
// faktycznie potrzebuje od razu widzieć te pola.
function ustawDomyslnyStanPanelu(dane) {
    const maJuzProdukty = !dane.demo && dane.liczba_produktow > 0;
    if (maJuzProdukty) zwinPanelKonfiguracji();
}

function przelaczPanelKonfiguracji() {
    const body = document.getElementById('configPanelBody');
    if (!body) return;
    if (body.style.display === 'none') rozwinPanelKonfiguracji();
    else zwinPanelKonfiguracji();
}

function zwinPanelKonfiguracji() {
    const body = document.getElementById('configPanelBody');
    const strzalka = document.getElementById('configPanelStrzalka');
    const skrot = document.getElementById('configPanelSkrot');
    if (body) body.style.display = 'none';
    if (strzalka) strzalka.innerText = '▸';
    if (skrot) { skrot.innerText = '✓ ' + t('config_panel_configured'); skrot.style.display = 'inline'; }
}

function rozwinPanelKonfiguracji() {
    const body = document.getElementById('configPanelBody');
    const strzalka = document.getElementById('configPanelStrzalka');
    const skrot = document.getElementById('configPanelSkrot');
    if (body) body.style.display = 'block';
    if (strzalka) strzalka.innerText = '▾';
    if (skrot) skrot.style.display = 'none';
}