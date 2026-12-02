(function () {
  "use strict";

  const state = {
    country: "SG",
    theme: "parchment",
    stocksBySymbol: {},
    snapshot: null,
    selectedSymbol: "MSTRc",
  };

  const els = {
    banner: document.getElementById("compliance-banner"),
    pill: document.getElementById("compliance-pill"),
    bannerMsg: document.getElementById("compliance-msg"),
    geoSelect: document.getElementById("geo-select"),
    btnTheme: document.getElementById("btn-theme-toggle"),
    btnRefresh: document.getElementById("btn-refresh-rpc"),
    proofBlock: document.getElementById("proof-block"),
    kpiTvl: document.getElementById("kpi-tvl"),
    kpiDiscount: document.getElementById("kpi-best-discount"),
    kpiDiscountSub: document.getElementById("kpi-best-discount-sub"),
    tbody: document.getElementById("b20-tbody"),
    form: document.getElementById("mandate-form"),
    fSymbol: document.getElementById("f-symbol"),
    fSide: document.getElementById("f-side"),
    fUsdc: document.getElementById("f-usdc"),
    fMaxSingle: document.getElementById("f-max-single"),
    fMaxPrem: document.getElementById("f-max-prem"),
    fDexOverride: document.getElementById("f-dex-override"),
    fAaveHf: document.getElementById("f-aave-hf"),
    mandateReceipt: document.getElementById("mandate-receipt"),
    btnX402Unpaid: document.getElementById("btn-x402-unpaid"),
    btnX402Paid: document.getElementById("btn-x402-paid"),
    x402Output: document.getElementById("x402-output"),
    aaveCollat: document.getElementById("aave-collat"),
    aaveDebt: document.getElementById("aave-debt"),
    btnAaveRescue: document.getElementById("btn-aave-rescue"),
    aaveOutput: document.getElementById("aave-output"),
  };

  function shortAddr(addr) {
    if (!addr || addr.length < 12) return addr || "";
    return addr.slice(0, 8) + "..." + addr.slice(-6);
  }

  function formatUsd(n, digits) {
    const d = typeof digits === "number" ? digits : 2;
    return "$" + Number(n || 0).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
  }

  function highlightErc8021Calldata(hexStr) {
    if (!hexStr) return "";
    const marker = "80218021802180218021802180218021";
    const lower = hexStr.toLowerCase();
    if (!lower.endsWith(marker)) {
      return escapeHtml(hexStr);
    }
    const suffixStart = Math.max(2, hexStr.length - 66);
    const head = escapeHtml(hexStr.slice(0, suffixStart));
    const tail = escapeHtml(hexStr.slice(suffixStart));
    return head + '<span class="erc8021-highlight" title="ERC-8021 Builder Code Attribution Suffix">' + tail + "</span>";
  }

  function escapeHtml(raw) {
    return String(raw)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function updateBannerUI() {
    const restricted = ["US", "PR", "UM", "VI", "GU", "AS", "MP", "KP", "IR", "CU", "SY"].includes(state.country);
    if (restricted) {
      els.banner.classList.add("us-locked");
      els.pill.textContent = "HTTP 451 GEO-FENCE LOCKED (" + state.country + ")";
      els.bannerMsg.innerHTML =
        "Execution Endpoints Hard-Blocked per Official Rules (<strong>HTTP 451 Unavailable For Legal Reasons</strong>) · Read-Only Base Mainnet Audit Open";
    } else {
      els.banner.classList.remove("us-locked");
      els.pill.textContent = "NON-US ELIGIBLE (" + state.country + ") · EXECUTION UNLOCKED";
      els.bannerMsg.innerHTML =
        "ADGM Non-Custodial Guardrail Active · ERC-8021 Attribution Suffix: <strong>bc_guardedstock (0x8021...)</strong>";
    }
  }

  function renderSnapshot(data) {
    state.snapshot = data;
    state.stocksBySymbol = {};
    let totalTvl = 0;
    let minSpread = Infinity;
    let minSpreadSym = "";

    (data.stocks || []).forEach(function (st) {
      state.stocksBySymbol[st.symbol] = st;
      totalTvl += Number(st.tvl_market_cap_usd || 0);
      if (st.nav_spread_bps < minSpread) {
        minSpread = st.nav_spread_bps;
        minSpreadSym = st.symbol;
      }
    });

    if (!state.stocksBySymbol[state.selectedSymbol] && data.stocks && data.stocks[0]) {
      state.selectedSymbol = data.stocks[0].symbol;
      els.fSymbol.value = state.selectedSymbol;
    }

    els.proofBlock.textContent = "#" + Number(data.block_number).toLocaleString("en-US");
    els.kpiTvl.textContent = formatUsd(totalTvl, 0);
    if (minSpreadSym) {
      const sign = minSpread >= 0 ? "+" : "";
      els.kpiDiscount.textContent = sign + minSpread.toFixed(2) + " bps (" + minSpreadSym + ")";
      els.kpiDiscountSub.textContent =
        minSpread <= 0
          ? "Trading below Chainlink Total-Return NAV on Aerodrome (tickSpacing=10)"
          : "Tight institutional spread vs Chainlink Total-Return NAV";
    }

    const rowsHtml = (data.stocks || [])
      .map(function (st) {
        const spreadSign = st.nav_spread_bps >= 0 ? "+" : "";
        const spreadClass =
          st.nav_spread_bps <= -5
            ? "text-green"
            : st.nav_spread_bps > 120
            ? "text-red"
            : "text-amber";

        let badgeClass = "badge-amber";
        if (st.regime_signal === "DISCOUNT_ALPHA_CAPTURE" || st.nav_spread_bps <= -5) badgeClass = "badge-green";
        if (st.regime_signal === "HIGH_PREMIUM_GUARD_BLOCK" || st.oracle_paused) badgeClass = "badge-red";

        const isSel = st.symbol === state.selectedSymbol ? "selected-row" : "";
        return (
          '<tr class="' + isSel + '" data-symbol="' + escapeHtml(st.symbol) + '">' +
          '<td><div class="ticker-symbol">' + escapeHtml(st.symbol) + "</div>" +
          '<div class="ticker-sub">' + escapeHtml(st.company_name) + "</div></td>" +
          '<td><a class="addr-chip" href="https://basescan.org/address/' + encodeURIComponent(st.token_address) + '" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()">' + escapeHtml(shortAddr(st.token_address)) + "</a></td>" +
          '<td class="num">' + Number(st.multiplier).toFixed(6) + "x</td>" +
          '<td class="num">' + formatUsd(st.chainlink_total_return_nav_usd, 2) + "</td>" +
          '<td class="num">' + formatUsd(st.aerodrome_dex_price_usd, 2) + "</td>" +
          '<td class="num ' + spreadClass + '">' + spreadSign + Number(st.nav_spread_bps).toFixed(2) + " bps</td>" +
          '<td><span class="badge ' + badgeClass + '">' + escapeHtml(st.regime_signal) + "</span></td>" +
          "</tr>"
        );
      })
      .join("");

    els.tbody.innerHTML = rowsHtml;
    Array.from(els.tbody.querySelectorAll("tr[data-symbol]")).forEach(function (tr) {
      tr.addEventListener("click", function () {
        const sym = tr.getAttribute("data-symbol");
        selectSymbol(sym);
      });
    });

    if (state.stocksBySymbol[state.selectedSymbol] && !els.fDexOverride.value) {
      els.fDexOverride.value = state.stocksBySymbol[state.selectedSymbol].aerodrome_dex_price_usd.toFixed(2);
    }
  }

  function selectSymbol(sym) {
    if (!state.stocksBySymbol[sym]) return;
    state.selectedSymbol = sym;
    els.fSymbol.value = sym;
    els.fDexOverride.value = state.stocksBySymbol[sym].aerodrome_dex_price_usd.toFixed(2);
    if (state.snapshot) renderSnapshot(state.snapshot);
  }

  async function loadSnapshot(forceRefresh) {
    const q = forceRefresh ? "?refresh=1" : "";
    const resp = await fetch("/api/v1/b20/snapshot" + q, {
      headers: { "X-Geo-Country": state.country },
    });
    const data = await resp.json();
    if (resp.ok && data.stocks) {
      renderSnapshot(data);
    }
  }

  async function submitMandateSimulation(evt) {
    if (evt) evt.preventDefault();
    const isBuy = !els.fSide || els.fSide.value !== "sell";
    const body = {
      symbol: els.fSymbol.value,
      isBuy: isBuy,
      usdcAmount: Number(els.fUsdc.value),
      maxSingleTradeUsdc: Number(els.fMaxSingle.value),
      maxNavPremiumBps: Number(els.fMaxPrem.value),
      overrideDexPriceUsd: els.fDexOverride.value ? Number(els.fDexOverride.value) : null,
      aaveHealthFactor: Number(els.fAaveHf.value),
    };

    const resp = await fetch("/api/v1/execute/simulate-mandate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Geo-Country": state.country,
      },
      body: JSON.stringify(body),
    });
    const data = await resp.json();

    if (resp.status === 451) {
      els.mandateReceipt.className = "receipt-box blocked";
      els.mandateReceipt.innerHTML =
        '<div class="receipt-headline text-red">HTTP 451 UNAVAILABLE FOR LEGAL REASONS · EXECUTION HARD-BLOCKED</div>' +
        "<div><strong>Reason Code:</strong> " + escapeHtml(data.reason_code) + " (" + escapeHtml(data.country_code) + ")</div>" +
        "<div><strong>Message:</strong> " + escapeHtml(data.message) + "</div>" +
        '<div style="margin-top:6px;font-size:11px;color:var(--ink-secondary);">' +
        escapeHtml(data.legal_disclaimer) +
        "</div>";
      return;
    }

    if (resp.status === 400 || resp.status === 422) {
      els.mandateReceipt.className = "receipt-box blocked";
      els.mandateReceipt.innerHTML =
        '<div class="receipt-headline text-red">HTTP ' + resp.status + " INPUT VALIDATION REJECTED</div>" +
        "<div><strong>Field:</strong> " + escapeHtml(data.field || "request") + "</div>" +
        "<div><strong>Reason:</strong> " + escapeHtml(data.error || "Invalid input") + "</div>";
      return;
    }

    const r = data.receipt || {};
    if (r.decision === "APPROVED") {
      const route = data.selectedRoute || {};
      const bankr = data.bankrEnvelope || {};
      const sideWord = r.is_buy ? "BUY" : "SELL";
      els.mandateReceipt.className = "receipt-box approved";
      els.mandateReceipt.innerHTML =
        '<div class="receipt-headline text-green">MANDATE APPROVED (' + sideWord + ") · EIP-712 · ERC-8021 ATTRIBUTED</div>" +
        "<div><strong>Selected Route:</strong> " + escapeHtml(route.venue) + " (tickSpacing=" + escapeHtml(route.tick_spacing) + ", Router " + escapeHtml(shortAddr(route.router_address)) + ")</div>" +
        "<div><strong>NAV Spread:</strong> " + (r.nav_spread_bps >= 0 ? "+" : "") + r.nav_spread_bps + " bps (DEX $" + r.quoted_price_usd + " vs Chainlink NAV $" + r.nav_price_usd + ")</div>" +
        "<div><strong>Receipt Hash:</strong> " + escapeHtml(shortAddr(r.receipt_hash)) + " · <strong>Bankr Submit:</strong> " + escapeHtml(bankr.walletSubmitEndpoint || "") + "</div>" +
        '<div class="calldata-pre">' + highlightErc8021Calldata(r.attributed_calldata) + "</div>";
    } else {
      els.mandateReceipt.className = "receipt-box blocked";
      els.mandateReceipt.innerHTML =
        '<div class="receipt-headline text-red">MANDATE BLOCKED · ' + escapeHtml(r.violation_code) + "</div>" +
        "<div><strong>Guardrail Reason:</strong> " + escapeHtml(r.reason) + "</div>" +
        "<div><strong>Mandate Digest:</strong> " + escapeHtml(shortAddr(r.mandate_digest)) + " · <strong>Receipt Hash:</strong> " + escapeHtml(shortAddr(r.receipt_hash)) + "</div>";
    }
  }

  async function runX402(paid) {
    const q = paid ? "?demo_pay=1" : "";
    const resp = await fetch("/api/v1/x402/alpha-signal" + q, {
      headers: { "X-Geo-Country": state.country },
    });
    const data = await resp.json();
    if (resp.status === 402) {
      const acc = (data.accepts && data.accepts[0]) || {};
      els.x402Output.className = "receipt-box blocked";
      els.x402Output.innerHTML =
        '<div class="receipt-headline text-amber">HTTP 402 PAYMENT REQUIRED · x402 CHALLENGE ISSUED</div>' +
        "<div><strong>Asset:</strong> Base USDC (" + escapeHtml(shortAddr(acc.asset)) + ") · <strong>Amount:</strong> 10,000 raw ($0.01 USDC)</div>" +
        "<div><strong>ERC-8021 Suffix Required:</strong> <code>" + escapeHtml((acc.extra && acc.extra.erc8021DataSuffix) || "") + "</code></div>";
      return;
    }

    const topSig = (data.signals && data.signals[0]) || {};
    els.x402Output.className = "receipt-box approved";
    els.x402Output.innerHTML =
      '<div class="receipt-headline text-green">HTTP 200 x402 SETTLED ($0.01 USDC) · ALPHA STREAM UNLOCKED</div>' +
      "<div><strong>Top Ranked Signal:</strong> " + escapeHtml(topSig.symbol) + " (" + topSig.navSpreadBps + " bps · " + escapeHtml(topSig.guardrailAction) + ")</div>" +
      '<div class="calldata-pre">' + highlightErc8021Calldata(data.settlementCalldata) + "</div>";
  }

  async function runAaveRescue() {
    const resp = await fetch("/api/v1/aave/rescue", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Geo-Country": state.country,
      },
      body: JSON.stringify({
        totalCollateralUsd: Number(els.aaveCollat.value),
        totalDebtUsd: Number(els.aaveDebt.value),
      }),
    });
    const data = await resp.json();
    if (resp.status === 451) {
      els.aaveOutput.className = "receipt-box blocked";
      els.aaveOutput.innerHTML =
        '<div class="receipt-headline text-red">HTTP 451 GEO-FENCE BLOCK (' + escapeHtml(data.country_code) + ")</div>" +
        "<div>" + escapeHtml(data.message) + "</div>";
      return;
    }
    if (resp.status === 400 || resp.status === 422) {
      els.aaveOutput.className = "receipt-box blocked";
      els.aaveOutput.innerHTML =
        '<div class="receipt-headline text-red">HTTP ' + resp.status + " INVALID INPUT</div>" +
        "<div>" + escapeHtml(data.error || "Invalid input") + "</div>";
      return;
    }

    const plan = data.rescuePlan || {};
    if (plan.rescueTriggered) {
      els.aaveOutput.className = "receipt-box approved";
      els.aaveOutput.innerHTML =
        '<div class="receipt-headline text-amber">AUTO-DELEVERAGE TRIGGERED · HF ' +
        Number(plan.preHealthFactor).toFixed(3) +
        "x → " +
        Number(plan.projectedPostHealthFactor).toFixed(3) +
        "x</div>" +
        "<div><strong>Repay Amount:</strong> $" + Number(plan.repayUsdcFormatted).toFixed(2) + " USDC (" + plan.repayUsdcRaw + " raw · nonce #" + plan.intentNonce + ")</div>" +
        '<div class="calldata-pre">' + highlightErc8021Calldata(plan.attributedCalldata) + "</div>";
    } else {
      els.aaveOutput.className = "receipt-box";
      els.aaveOutput.innerHTML =
        '<div class="receipt-headline text-green">POSITION HEALTHY (' + Number(plan.preHealthFactor).toFixed(3) + "x >= 1.650x)</div>" +
        "<div>No emergency USDC repayment needed.</div>";
    }
  }

  // Event bindings
  els.geoSelect.addEventListener("change", function () {
    state.country = els.geoSelect.value;
    updateBannerUI();
  });

  if (els.btnTheme) {
    els.btnTheme.addEventListener("click", function () {
      state.theme = state.theme === "parchment" ? "charcoal" : "parchment";
      if (state.theme === "charcoal") {
        document.documentElement.setAttribute("data-theme", "charcoal");
        els.btnTheme.textContent = "Theme: Charcoal";
      } else {
        document.documentElement.removeAttribute("data-theme");
        els.btnTheme.textContent = "Theme: Parchment";
      }
    });
  }

  els.btnRefresh.addEventListener("click", function () {
    loadSnapshot(true);
  });

  els.fSymbol.addEventListener("change", function () {
    selectSymbol(els.fSymbol.value);
  });

  els.form.addEventListener("submit", submitMandateSimulation);
  els.btnX402Unpaid.addEventListener("click", function () {
    runX402(false);
  });
  els.btnX402Paid.addEventListener("click", function () {
    runX402(true);
  });
  els.btnAaveRescue.addEventListener("click", runAaveRescue);

  document.querySelectorAll("[data-preset]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const preset = btn.getAttribute("data-preset");
      if (preset === "discount_pass") {
        state.country = "SG";
        els.geoSelect.value = "SG";
        if (els.fSide) els.fSide.value = "buy";
        updateBannerUI();
        selectSymbol("MSTRc");
        const st = state.stocksBySymbol["MSTRc"];
        if (st) {
          els.fDexOverride.value = st.aerodrome_dex_price_usd.toFixed(2);
        }
        els.fUsdc.value = "15.0";
        els.fMaxSingle.value = "25.0";
        els.fMaxPrem.value = "120";
        els.fAaveHf.value = "2.15";
        submitMandateSimulation();
      } else if (preset === "weekend_spike_block") {
        state.country = "SG";
        els.geoSelect.value = "SG";
        if (els.fSide) els.fSide.value = "buy";
        updateBannerUI();
        selectSymbol("NVDAc");
        const st = state.stocksBySymbol["NVDAc"];
        const baseNav = st ? st.chainlink_total_return_nav_usd : 155.96;
        els.fDexOverride.value = (baseNav * 1.034).toFixed(2);
        els.fUsdc.value = "18.0";
        els.fMaxPrem.value = "120";
        els.fAaveHf.value = "2.10";
        submitMandateSimulation();
      } else if (preset === "us_451_block") {
        state.country = "US";
        els.geoSelect.value = "US";
        updateBannerUI();
        submitMandateSimulation();
      }
    });
  });

  updateBannerUI();
  loadSnapshot(false);
})();
