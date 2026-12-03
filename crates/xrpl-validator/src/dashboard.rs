//! Self-contained zero-dependency dark-mode operator dashboard (`GET /`, `GET /dashboard`)
//! styled with the XRP Brand Toolkit 2026 design system.

/// Embedded Challenger Bonneville dusk hero photography (`GET /assets/hero.jpg`).
pub const DASHBOARD_HERO_JPG: &[u8] = include_bytes!("../assets/hero.jpg");

/// Embedded Challenger brand icon (`GET /assets/icon-192.png`).
pub const DASHBOARD_ICON_PNG: &[u8] = include_bytes!("../assets/icon-192.png");

/// Complete self-contained HTML/CSS/JS operator dashboard served on `GET /` and `GET /dashboard`.
///
/// Uses dark `#141414` default tokens, zero external CDNs/fonts/scripts, and strict
/// `textContent` / `createElement` DOM rendering.
pub const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#141414">
<meta name="description" content="Challenger — Rust XRP Ledger validator operator dashboard and live consensus telemetry.">
<meta property="og:title" content="Challenger — Rust XRPL Validator">
<meta property="og:description" content="Live XRP Ledger consensus, Bonneville flat-state telemetry, overlay peering, and amendment tracking.">
<meta property="og:image" content="/assets/hero.jpg">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="/assets/hero.jpg">
<link rel="icon" type="image/png" sizes="192x192" href="/assets/icon-192.png">
<link rel="apple-touch-icon" href="/assets/icon-192.png">
<title>Challenger</title>
<style>
:root{
  --white:#141414; --black:#F0F3F7;
  --gray-100:#1D1F22; --gray-200:#282B2F; --gray-300:#3A3E44; --gray-400:#8A919A; --gray-500:#A1A8B0;
  --green-100:#102A1A; --green-200:#70EE97; --green-300:#21E46B; --green-400:#21E46B; --green-500:#70EE97;
  --lilac-100:#231A38; --lilac-400:#A98BFF; --red-100:#3A1810; --red-400:#FF7A52; --red-500:#FF9A7A;
  --yellow-100:#26231A; --yellow-400:#E1DB26; --blue-100:#132238; --blue-500:#7AA8FF;
  --ink:#E6EAF0; --ink-2:#CAD4DF; --on-accent:#141414;
  --sans:"Booton","Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  --display:"Booton","Inter Tight","Inter",system-ui,-apple-system,sans-serif;
  --mono:ui-monospace,"SF Mono","JetBrains Mono",Menlo,Consolas,monospace;
  --fs-title:clamp(34px,3.6vw,48px); --fs-heading:24px; --fs-body:16px; --fs-small:14px;
  --hair:rgba(240,243,247,.12); --hair-2:rgba(240,243,247,.22);
  --ease:cubic-bezier(.2,.7,.2,1);
  --side:248px;
}
*{box-sizing:border-box;margin:0;padding:0}
html{-webkit-text-size-adjust:100%}
html,body{height:100%;overflow:hidden}
body{font-family:var(--sans);font-size:var(--fs-body);font-weight:400;line-height:1.5;color:var(--black);background:var(--white);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;font-variant-numeric:tabular-nums}
a{color:inherit;text-decoration:none}
button,input,select,textarea{font:inherit;color:inherit}
button{background:none;border:0;cursor:pointer}
svg{display:block}
b,strong{font-weight:600}
:focus-visible{outline:2px solid var(--green-400);outline-offset:2px;border-radius:2px}
code,kbd,.mono,.addr{font-family:var(--mono);font-size:var(--fs-small);font-weight:400;direction:ltr;unicode-bidi:isolate}
.nw{white-space:nowrap}
.wrap-break{overflow-wrap:anywhere}

/* ---------- shell ---------- */
.shell{display:grid;grid-template-columns:var(--side) 1fr;height:100dvh;min-height:0;overflow:hidden;transition:grid-template-columns .18s var(--ease)}
.side{position:sticky;top:0;height:100dvh;overflow-y:auto;overflow-x:hidden;scrollbar-width:thin;scrollbar-color:var(--gray-300) transparent;border-right:1px solid var(--hair);background:var(--white);display:flex;flex-direction:column;padding:18px 12px 14px;font-size:var(--fs-small)}
body.nav-collapsed .shell{grid-template-columns:0 1fr}
body.nav-collapsed .side{padding:0;border-right:0;opacity:0;pointer-events:none;overflow:hidden}
.side__brand{display:flex;align-items:center;gap:10px;padding:4px 10px 18px}
.side__brand img{width:28px;height:28px;border-radius:7px;border:1px solid var(--hair-2);flex-shrink:0}
.side__brand svg{height:18px;width:auto;color:var(--black);flex-shrink:0}
.side__brand span{padding-left:10px;border-left:1px solid var(--hair-2);line-height:16px;color:var(--ink-2);font-weight:600}
.side nav{display:flex;flex-direction:column;gap:2px;flex-shrink:0;margin-bottom:12px}
.side h6{font-size:var(--fs-small);font-weight:600;color:var(--gray-500);padding:12px 10px 4px;margin-top:6px;border-top:1px solid var(--hair)}
.side nav a{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 10px;border-radius:6px;color:var(--ink-2)}
.side nav a:hover{background:var(--gray-100);color:var(--black)}
.side nav a[aria-current="page"]{background:var(--gray-100);color:var(--black);font-weight:600;box-shadow:inset 2px 0 0 var(--green-400)}
.side nav a .count{color:var(--gray-500);font-weight:400}
.side__foot{margin-top:auto;padding:12px 8px 2px;border-top:1px solid var(--hair);display:flex;align-items:center;gap:10px;flex-shrink:0}
.avatar{width:28px;height:28px;border-radius:50%;background:var(--green-100);color:var(--green-400);border:1px solid var(--hair-2);display:grid;place-items:center;font-size:var(--fs-small);font-weight:600;flex-shrink:0}
.side__foot .who{min-width:0}
.side__foot .who b{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.side__foot .who span{display:block;color:var(--gray-500);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

.main{min-width:0;min-height:0;height:100%;display:flex;flex-direction:column}
.top{position:relative;z-index:20;background:var(--white);border-bottom:1px solid var(--hair);min-height:48px;display:flex;align-items:center;gap:8px;padding:8px 18px;flex-wrap:nowrap;overflow:hidden}
.top .searchbox{flex:1 1 120px;max-width:340px;min-width:80px}
.top input[type=search]{width:100%;height:32px;padding:0 12px;border:1px solid var(--hair-2);border-radius:999px;background:var(--gray-100);font-size:13px}
.top input[type=search]:focus{background-color:var(--white);outline:2px solid var(--black);outline-offset:0;border-color:transparent}
.top .menu{display:inline-grid;place-items:center;width:32px;height:32px;border-radius:8px;border:1px solid var(--hair-2);background:var(--white);color:var(--ink-2);flex-shrink:0;transition:border-color .15s,color .15s}
.top .menu:hover{border-color:var(--black);color:var(--black)}
.top__right{margin-left:auto;display:flex;align-items:center;gap:6px;font-size:13px;color:var(--gray-500);flex-shrink:0;flex-wrap:nowrap}
.livepill{display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 10px;border-radius:999px;border:1px solid var(--hair-2);color:var(--ink-2);white-space:nowrap;font-size:13px}
.livepill i{width:7px;height:7px;border-radius:50%;background:var(--green-400)}
.livepill.is-err i{background:var(--red-400)}
.livepill.is-paused i{background:var(--yellow-400)}
.content{padding:36px 32px 88px;max-width:1320px;width:100%;flex:1;min-height:0;overflow-y:auto;-webkit-overflow-scrolling:touch}

/* ---------- type ---------- */
.h1{font-family:var(--display);font-weight:400;font-size:var(--fs-title);line-height:1.08;letter-spacing:-.03em}
.h2{font-family:var(--display);font-weight:400;font-size:var(--fs-heading);line-height:1.25;letter-spacing:-.015em}
.h3{font-size:var(--fs-body);font-weight:600;line-height:1.35}
.lede{font-size:var(--fs-body);line-height:1.55;color:var(--ink-2);max-width:72ch}
.eyebrow,.small,.meta-line{font-size:var(--fs-small)}
.eyebrow{color:var(--gray-500)}
.muted{color:var(--gray-500)}
.section{margin-top:44px;content-visibility:auto;contain-intrinsic-size:auto 420px}
[id]{scroll-margin-top:80px}
.section-head{display:flex;justify-content:space-between;align-items:baseline;gap:16px;margin-bottom:14px;flex-wrap:wrap}

/* ---------- controls ---------- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:44px;padding:0 16px;border-radius:999px;font-size:var(--fs-small);font-weight:600;white-space:nowrap;border:1px solid transparent;transition:background .15s,border-color .15s,color .15s;flex-shrink:0}
.btn--black{background:var(--black);color:var(--white)}
.btn--black:hover{opacity:.88}
.btn--line{border-color:var(--hair-2);background:var(--white);color:var(--ink)}
.btn--line:hover{border-color:var(--black)}
.btn--green{background:var(--green-300);color:var(--on-accent)}
.btn--green:hover{background:var(--green-200)}
.btn--sm{height:32px;padding:0 11px;font-size:13px}
.chip{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 11px;border-radius:999px;border:1px solid var(--hair-2);font-size:var(--fs-small);white-space:nowrap;color:var(--ink-2);background:var(--white)}
.chip:hover{border-color:var(--black)}
.chip--dark,.chip[aria-pressed="true"]{background:var(--black);color:var(--white);border-color:var(--black);font-weight:600}
.chip--soft{background:var(--gray-100);border-color:transparent}
.seg{display:inline-flex;align-items:center;border:1px solid var(--hair-2);border-radius:999px;padding:2px;gap:2px;flex-shrink:0;height:32px}
.seg button{height:26px;min-width:34px;padding:0 9px;border-radius:999px;font-size:13px;color:var(--ink-2)}
.seg button[aria-pressed="true"]{background:var(--black);color:var(--white);font-weight:600}

/* ---------- status dots ---------- */
.st{display:inline-flex;align-items:center;gap:8px;font-size:var(--fs-small);white-space:nowrap;color:var(--ink-2)}
.st::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--gray-400);flex-shrink:0}
.st--on::before{background:var(--green-400)}
.st--warn::before{background:var(--yellow-400)}
.st--open::before{background:var(--lilac-400)}
.st--bad{color:var(--red-500)}.st--bad::before{background:var(--red-400)}
.st--run::before{background:var(--blue-500);animation:pulse 1s infinite}
@keyframes pulse{50%{opacity:.3}}

/* ---------- surfaces ---------- */
.card{border:1px solid var(--hair);background:var(--white);padding:20px}
.card--soft{background:var(--gray-100);border-color:transparent}
.paper{background-color:var(--green-100);background-image:linear-gradient(rgba(33,228,107,.12) 1px,transparent 1px),linear-gradient(90deg,rgba(33,228,107,.12) 1px,transparent 1px);background-size:24px 24px;background-position:-1px -1px;border:1px solid var(--hair);padding:24px}
.grid{display:grid;gap:16px}
.g2{grid-template-columns:repeat(2,minmax(0,1fr))}
.g3{grid-template-columns:repeat(3,minmax(0,1fr))}
.g4{grid-template-columns:repeat(4,minmax(0,1fr))}
.grid>*,.main,.content{min-width:0}

.strip{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border:1px solid var(--hair);background:var(--white)}
.strip>div{padding:18px 20px;border-right:1px solid var(--hair)}
.strip>div:last-child{border-right:0}
.strip .k{font-size:var(--fs-small);color:var(--gray-500)}
.strip .v{font-size:var(--fs-heading);font-weight:600;letter-spacing:-.015em;line-height:1.25;margin-top:6px}
.strip .s{font-size:var(--fs-small);color:var(--gray-500);margin-top:4px}
.pipe{display:flex;flex-wrap:wrap;border:1px solid var(--hair);margin-top:16px}
.pipe>div{flex:1 1 140px;padding:14px 16px;border-right:1px solid var(--hair);min-width:0}
.pipe>div:last-child{border-right:0}
.pipe .k{font-size:var(--fs-small);color:var(--gray-500)}
.pipe .v{font-size:22px;font-weight:600;letter-spacing:-.02em;margin-top:4px}
.pipe .d{font-size:var(--fs-small);color:var(--gray-500);margin-top:2px}
.fall{display:flex;flex-direction:column;gap:8px;margin-top:12px}
.fall-row{display:grid;grid-template-columns:148px minmax(0,1fr) 88px;gap:8px;align-items:center;font-size:var(--fs-small)}
.fall-row .bar{height:8px;background:var(--gray-200);border-radius:999px;overflow:hidden}
.fall-row .bar i{display:block;height:100%;background:var(--green-400)}
.spark{display:flex;align-items:flex-end;gap:2px;height:44px;margin-top:12px}
.spark i{flex:1;background:var(--green-400);min-height:2px;border-radius:1px}
.fd-note{margin-top:8px}

.kv{display:grid;grid-template-columns:160px minmax(0,1fr);gap:8px 16px;font-size:var(--fs-small)}
.kv dt{color:var(--gray-500)}
.kv dd{min-width:0;overflow-wrap:anywhere}

table.t{width:100%;border-collapse:collapse;font-size:var(--fs-small)}
table.t th{font-weight:400;color:var(--gray-500);text-align:left;padding:0 14px 10px 0;border-bottom:1px solid var(--hair);white-space:nowrap}
table.t td{padding:11px 14px 11px 0;border-bottom:1px solid var(--hair);vertical-align:top}
table.t td.r,table.t th.r{text-align:right;font-variant-numeric:tabular-nums}
.tbl-wrap{overflow-x:auto}

.progress{height:8px;background:var(--gray-200);border-radius:999px;overflow:hidden}
.progress i{display:block;height:100%;background:var(--green-400);transition:width .25s var(--ease)}

.input,select.input,textarea.input{width:100%;min-height:40px;padding:8px 12px;border:1px solid var(--hair-2);border-radius:8px;background:var(--white);font-size:var(--fs-small)}
textarea.input{min-height:112px;resize:vertical;line-height:1.45;font-family:var(--mono)}
.input:focus{outline:2px solid var(--black);outline-offset:0;border-color:transparent}

.avalanche-bar{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:12px}
.avalanche-step{padding:12px;border:1px solid var(--hair);background:var(--gray-100)}
.avalanche-step.is-active{border-color:var(--green-400);background:var(--green-100)}

.prebox{background:var(--gray-100);border:1px solid var(--hair);padding:14px 16px;overflow:auto;max-height:420px;font-family:var(--mono);font-size:var(--fs-small);line-height:1.45;white-space:pre-wrap;overflow-wrap:anywhere}
.hero-banner{position:relative;overflow:hidden;border-radius:10px;border:1px solid rgba(240,243,247,.16);background-color:#141414;background-image:linear-gradient(102deg,rgba(14,14,16,.93) 0%,rgba(14,14,16,.76) 46%,rgba(14,14,16,.28) 100%),url('/assets/hero.jpg');background-size:cover;background-position:center 42%;padding:24px 26px;margin-bottom:18px;color:#F0F3F7}
.hero-banner .eyebrow{color:#70EE97;font-weight:600;letter-spacing:.04em;text-transform:uppercase;font-size:12px}
.hero-banner .h1{color:#F0F3F7;margin-top:4px;text-shadow:0 2px 16px rgba(0,0,0,.45)}
.hero-banner .lede{color:#CAD4DF;margin-top:6px;text-shadow:0 1px 10px rgba(0,0,0,.5)}
.hero-banner .st{color:#E6EAF0}
.hero-banner .chip--soft{background:rgba(20,20,20,.84);border-color:rgba(240,243,247,.2);color:#E6EAF0}
.hero-top{display:flex;justify-content:space-between;align-items:flex-start;gap:20px;flex-wrap:wrap;margin-bottom:0}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.empty-msg{padding:18px;border:1px dashed var(--hair-2);color:var(--gray-500);font-size:var(--fs-small)}

@media (max-width:1100px){
  .g4,.strip{grid-template-columns:repeat(2,minmax(0,1fr))}
  .strip>div:nth-child(2){border-right:0}
  .strip>div:nth-child(-n+2){border-bottom:1px solid var(--hair)}
}
@media (max-width:960px){
  .shell{grid-template-columns:1fr}
  .side{position:fixed;inset:0 auto 0 0;width:min(280px,88vw);z-index:60;transform:translateX(-100%);transition:transform .22s var(--ease);height:100dvh;opacity:1;pointer-events:auto;padding:18px 12px 14px;border-right:1px solid var(--hair)}
  body.nav-open .side{transform:none;box-shadow:0 0 0 100vmax rgba(0,0,0,.45)}
  .side nav a{min-height:40px}
  .top{padding:8px 14px;padding-left:max(14px,env(safe-area-inset-left));padding-right:max(14px,env(safe-area-inset-right))}
  .content{padding:16px 16px 32px}
}
@media (max-width:640px){
  .top{flex-wrap:wrap}
  .top__right{width:100%;justify-content:space-between;flex-wrap:wrap}
  .g2,.g3,.avalanche-bar{grid-template-columns:minmax(0,1fr)}
}
@media (max-width:560px){
  .g4{grid-template-columns:1fr}
  .kv{grid-template-columns:1fr}
}
@media (max-width:420px){
  .strip{grid-template-columns:repeat(2,minmax(0,1fr))}
  .strip>div{border-right:1px solid var(--hair);border-bottom:1px solid var(--hair);padding:12px}
  .strip>div:nth-child(2n){border-right:0}
  .fall-row{grid-template-columns:minmax(0,1fr) 72px}
  .fall-row .bar{grid-column:1 / -1}
  .pipe>div{flex:1 1 46%;border-right:0;border-bottom:1px solid var(--hair);padding:10px 12px}
  .pipe .v{font-size:18px}
  .h1{font-size:28px}
  .paper{padding:14px}
  .content{padding:12px 12px 24px}
}
@media (max-height:640px){
  .top{flex-wrap:nowrap;min-height:52px;max-height:52px;overflow:hidden}
  .top__right{flex-wrap:nowrap;min-width:0;overflow-x:auto}
  .top .searchbox{flex:1 1 72px;max-width:180px}
  .strip{display:none}
  .hero-top{margin-bottom:8px}
  .paper{padding:12px}
  .content{padding:8px 12px 16px}
  .lede{display:none}
  .h1{font-size:24px}
}
@media (max-width:1000px) and (max-height:640px){
  .shell{grid-template-columns:1fr}
  .side{position:fixed;inset:0 auto 0 0;width:min(280px,88vw);z-index:60;transform:translateX(-100%);height:100dvh}
  body.nav-open .side{transform:none;box-shadow:0 0 0 100vmax rgba(0,0,0,.45)}
  .top .menu{display:grid;place-items:center;width:44px;height:44px;flex-shrink:0}
}
/* ---------- Challenger Pipeline Waterfall & Real-Time Charts ---------- */
.wf-panel{margin-top:16px;border:1px solid var(--hair);border-radius:12px;background:var(--gray-100);padding:14px 16px;overflow:hidden}
.wf-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px}
.wf-title{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.wf-strip{display:flex;align-items:center;gap:6px;overflow-x:auto;padding:4px 0 10px;margin-bottom:6px;border-bottom:1px solid var(--hair);scrollbar-width:thin}
.wf-pill{font-family:var(--mono);font-size:12px;padding:3px 9px;border-radius:6px;border:1px solid var(--hair-2);background:var(--white);color:var(--ink-2);white-space:nowrap;flex-shrink:0}
.wf-pill.is-val{border-color:rgba(33,228,107,.45);color:var(--green-400);background:var(--green-100)}
.wf-pill.is-next{border-color:rgba(169,139,255,.65);color:var(--lilac-400);background:var(--lilac-100);font-weight:600}
.wf-svg-wrap{width:100%;overflow-x:auto}
.wf-svg{width:100%;min-width:760px;height:auto;display:block}
.wf-ribbon{fill:none;stroke-linecap:round;transition:stroke-width .35s var(--ease),opacity .35s var(--ease)}
.wf-flow{fill:none;stroke-linecap:round;stroke-dasharray:6 18;animation:wfFlow 1.6s linear infinite}
.wf-flow--slow{animation-duration:2.8s}
.wf-flow--fast{animation-duration:.9s}
.wf-flow--idle{animation:none;opacity:.15}
@keyframes wfFlow{from{stroke-dashoffset:48}to{stroke-dashoffset:0}}
.wf-node-lbl{font-family:var(--sans);font-size:12px;fill:var(--ink-2);font-weight:500}
.wf-node-val{font-family:var(--mono);font-size:12px;fill:var(--black);font-weight:600}
.wf-node-val--ok{fill:var(--green-400)}
.wf-node-val--warn{fill:var(--yellow-400)}
.wf-node-val--bad{fill:var(--red-400)}
.wf-node-val--blue{fill:var(--blue-500)}
.wf-node-val--lilac{fill:var(--lilac-400)}
.wf-tiles{display:grid;grid-template-columns:repeat(9,minmax(0,1fr));gap:8px;margin-top:12px}
.wf-tile{border:1px solid var(--hair);border-radius:8px;background:var(--white);padding:8px 9px;min-width:0;display:flex;flex-direction:column;gap:4px}
.wf-tile__top{display:flex;justify-content:space-between;align-items:baseline;gap:4px;font-size:11px}
.wf-tile__name{font-weight:600;color:var(--black);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.wf-tile__meta{font-family:var(--mono);font-size:10px;color:var(--gray-500);white-space:nowrap}
.wf-tile__val{font-family:var(--mono);font-size:12px;font-weight:600;color:var(--green-400);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.wf-tile canvas{width:100%;height:26px;display:block}
.rt-charts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-top:16px}
.rt-chart{border:1px solid var(--hair);border-radius:12px;background:var(--gray-100);padding:12px 14px;min-width:0}
.rt-chart__head{display:flex;justify-content:space-between;align-items:baseline;gap:8px;margin-bottom:8px;flex-wrap:wrap}
.rt-chart__title{font-size:13px;font-weight:600;color:var(--black)}
.rt-chart__legend{display:flex;gap:10px;font-family:var(--mono);font-size:11px;color:var(--ink-2);flex-wrap:wrap}
.rt-chart__legend span{display:inline-flex;align-items:center;gap:4px}
.rt-chart__legend i{width:8px;height:8px;border-radius:2px;display:inline-block}
.rt-chart canvas{width:100%;height:112px;display:block}
.tip-pop{position:fixed;top:0;left:0;z-index:999;max-width:300px;padding:10px 12px;border-radius:8px;border:1px solid var(--hair-2);border-left:3px solid var(--green-400);background:var(--white);color:var(--black);box-shadow:0 12px 32px rgba(0,0,0,.45);pointer-events:none;opacity:0;will-change:transform,opacity;transition:opacity .12s var(--ease);font-size:12px;line-height:1.45}
.tip-pop.is-vis{opacity:1}
.tip-pop__t{font-weight:600;color:var(--green-400);margin-bottom:3px;font-size:12px}
.tip-pop__b{color:var(--ink-2)}
[data-tip]{cursor:help}
.wf-tile[data-tip]:hover,.rt-chart[data-tip]:hover{border-color:rgba(33,228,107,.45)}
.info-dot{display:inline-grid;place-items:center;width:15px;height:15px;border-radius:50%;border:1px solid var(--hair-2);font-size:10px;font-family:var(--mono);color:var(--gray-500);margin-left:5px;vertical-align:middle}
@media (max-width:1180px){.wf-tiles{grid-template-columns:repeat(3,minmax(0,1fr))}.rt-charts{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.001ms!important;transition-duration:.001ms!important}
}
</style>
</head>
<body>
<div class="shell">
  <aside class="side" aria-label="Primary navigation">
    <div class="side__brand">
      <img src="/assets/icon-192.png" alt="Challenger" width="28" height="28">
      <span>Challenger</span>
    </div>

    <nav id="sideNav">
      <a href="#overview" aria-current="page"><span>Overview</span><span class="count" id="navSeq">—</span></a>
      <a href="#consensus"><span>RCPA Consensus</span><span class="count" id="navPhase">—</span></a>
      <a href="#ledger"><span>Ledger &amp; SHAMap</span><span class="count" id="navDrops">—</span></a>
      <a href="#overlay"><span>Overlay &amp; TLS</span><span class="count" id="navPeers">—</span></a>
      <a href="#amendments"><span>96 Amendments</span><span class="count" id="navAmends">—</span></a>
      <a href="#nodestore"><span>NodeStore Stats</span><span class="count" id="navStore">—</span></a>
      <h6>Operator Tools</h6>
      <a href="#rpc"><span>JSON-RPC Inspector</span><span class="count">POST /</span></a>
      <a href="/api/telemetry" target="_blank" rel="noopener"><span>Telemetry JSON</span><span class="count">/api</span></a>
      <a href="/metrics" target="_blank" rel="noopener"><span>Prometheus Metrics</span><span class="count">0.0.4</span></a>
    </nav>

    <div class="side__foot">
      <div class="avatar" id="nodeAvatar">XR</div>
      <div class="who">
        <b id="sideNodeState">connecting</b>
        <span class="mono" id="sideNodeKey">n9...</span>
      </div>
    </div>
  </aside>

  <div class="main">
    <header class="top">
      <button class="menu" id="menuBtn" type="button" aria-label="Toggle sidebar" aria-expanded="true" title="Toggle sidebar">&#9776;</button>
      <div class="searchbox">
        <input type="search" id="globalFilter" placeholder="Filter amendments, peers, hashes, or disputes...">
      </div>
      <div class="top__right">
        <span class="livepill" id="livePill"><i></i><span id="liveText">Live · SSE</span></span>
        <div class="seg" role="group" aria-label="Realtime sync mode">
          <button type="button" data-poll="-1" aria-pressed="true">SSE</button>
          <button type="button" data-poll="1000">1s</button>
          <button type="button" data-poll="5000">5s</button>
          <button type="button" data-poll="0">Pause</button>
        </div>
        <button type="button" class="btn btn--line btn--sm" id="refreshBtn">Refresh</button>
      </div>
    </header>

    <main class="content">
      <section id="overview" class="paper">
        <div class="hero-banner">
        <div class="hero-top">
          <div>
            <div class="eyebrow">Challenger · operator view</div>
            <h1 class="h1" id="heroTitle">xrpl-validator</h1>
            <p class="lede" id="heroSubtitle">Initializing runtime telemetry from /api/telemetry...</p>
          </div>
          <div class="toolbar">
            <span class="st" id="heroServerState">loading</span>
            <span class="chip chip--soft mono" id="heroTransport">transport: —</span>
            <span class="chip chip--soft mono" id="heroUptime">uptime: 0s</span>
          </div>
        </div>
        </div>

        <div class="strip">
          <div data-tip-title="Validated Ledger" data-tip="Highest ledger sequence confirmed by a quorum of trusted UNL validators. Complete ranges show contiguous ledgers stored locally.">
            <div class="k">Validated Ledger<span class="info-dot">?</span></div>
            <div class="v" id="kpiValidatedSeq">—</div>
            <div class="s mono wrap-break" id="kpiCompleteLedgers">complete: —</div>
          </div>
          <div data-tip-title="RCPA Consensus" data-tip="Current Ripple Consensus Protocol Algorithm phase (open, establish, processing, accepted) and node mode (observing, proposing, wrongLedger, switchedLedger).">
            <div class="k">RCPA Consensus<span class="info-dot">?</span></div>
            <div class="v" id="kpiPhase">—</div>
            <div class="s" id="kpiRoundMeta">mode: —</div>
          </div>
          <div data-tip-title="Overlay &amp; TLS" data-tip="Active P2P overlay peers connected over mutual TLS, plus cumulative inbound (rx) and outbound (tx) protocol frames.">
            <div class="k">Overlay &amp; TLS<span class="info-dot">?</span></div>
            <div class="v" id="kpiPeers">—</div>
            <div class="s" id="kpiMsgTotals">rx 0 / tx 0</div>
          </div>
          <div data-tip-title="Amendments &amp; Flag 256" data-tip="Enabled protocol amendments active in the validated state tree and countdown to the next flag ledger (every 256th ledger where amendment votes tally).">
            <div class="k">Amendments &amp; Flag 256<span class="info-dot">?</span></div>
            <div class="v" id="kpiAmends">—</div>
            <div class="s" id="kpiFlagCountdown">next flag: —</div>
          </div>
        </div>
        <div class="pipe" id="ledgerPipe"></div>
        <p class="small muted fd-note">Ledger positions are this process. Rates are the change since the previous poll, not a network measurement.</p>

        <div class="wf-panel" id="challengerWaterfallPanel">
          <div class="wf-head">
            <div class="wf-title" data-tip-title="Challenger Pipeline Waterfall" data-tip="End-to-end live flow from TLS peer ingress and open transaction pool through the priority event loop, sharded SHAMap sync, RCPA consensus, CloseLedger, Bonneville FlatState, and off-loop TxLog persistence. Hover any stage or tile for details.">
              <h3 class="h3">Challenger Pipeline Waterfall<span class="info-dot">?</span></h3>
              <span class="chip chip--soft mono" id="wfSummaryBadge">live pipeline</span>
            </div>
            <div class="seg" role="group" aria-label="Waterfall units" data-tip-title="Display Units" data-tip="Switch waterfall stage values between raw cumulative counts and percentage share of ingress / stage volume.">
              <button type="button" data-wf-unit="count" aria-pressed="true" style="height:28px;min-width:56px">Count</button>
              <button type="button" data-wf-unit="pct" aria-pressed="false" style="height:28px;min-width:56px">Pct %</button>
            </div>
          </div>
          <div class="wf-strip" id="wfLedgerStrip" aria-label="Recent ledgers" data-tip-title="Recent Ledgers Strip" data-tip="Most recent closed and validated ledgers tracked by this validator (green = validated by UNL quorum, lilac = active open ledger being built)."></div>
          <div class="wf-svg-wrap">
            <svg id="wfSvg" class="wf-svg" viewBox="0 0 1120 270" aria-label="Challenger pipeline waterfall">
              <defs>
                <linearGradient id="wfGradBlue" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#7AA8FF" stop-opacity="0.85"/>
                  <stop offset="100%" stop-color="#21E46B" stop-opacity="0.85"/>
                </linearGradient>
                <linearGradient id="wfGradGreen" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#21E46B" stop-opacity="0.9"/>
                  <stop offset="100%" stop-color="#70EE97" stop-opacity="0.9"/>
                </linearGradient>
                <linearGradient id="wfGradWarn" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#7AA8FF" stop-opacity="0.6"/>
                  <stop offset="100%" stop-color="#E1DB26" stop-opacity="0.85"/>
                </linearGradient>
                <linearGradient id="wfGradBad" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#A98BFF" stop-opacity="0.55"/>
                  <stop offset="100%" stop-color="#FF7A52" stop-opacity="0.9"/>
                </linearGradient>
                <linearGradient id="wfGradLilac" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#7AA8FF" stop-opacity="0.75"/>
                  <stop offset="100%" stop-color="#A98BFF" stop-opacity="0.9"/>
                </linearGradient>
              </defs>
              <!-- Stage vertical guides -->
              <line x1="120" y1="20" x2="120" y2="238" stroke="rgba(240,243,247,0.10)" stroke-width="1"/>
              <line x1="990" y1="20" x2="990" y2="238" stroke="rgba(240,243,247,0.10)" stroke-width="1"/>
              <!-- Base ribbons -->
              <path id="wfPathTls" class="wf-ribbon" d="M 65 72 C 95 72, 95 106, 130 106 L 235 106" stroke="url(#wfGradBlue)" stroke-width="4" opacity="0.45"/>
              <path id="wfPathPool" class="wf-ribbon" d="M 65 142 C 95 142, 95 106, 130 106" stroke="url(#wfGradLilac)" stroke-width="3" opacity="0.45"/>
              <path id="wfPathUnused" class="wf-ribbon" d="M 235 106 C 300 106, 305 46, 395 46" stroke="url(#wfGradBad)" stroke-width="2" opacity="0.55"/>
              <path id="wfPathLoop" class="wf-ribbon" d="M 235 106 C 305 106, 315 162, 395 162" stroke="url(#wfGradBlue)" stroke-width="5" opacity="0.5"/>
              <path id="wfPathHeld" class="wf-ribbon" d="M 395 162 C 460 162, 470 96, 560 96" stroke="url(#wfGradWarn)" stroke-width="2" opacity="0.55"/>
              <path id="wfPathSync" class="wf-ribbon" d="M 395 162 C 465 162, 475 212, 560 212" stroke="url(#wfGradBlue)" stroke-width="5" opacity="0.5"/>
              <path id="wfPathWrong" class="wf-ribbon" d="M 560 212 C 635 212, 650 156, 745 156" stroke="url(#wfGradBad)" stroke-width="2" opacity="0.55"/>
              <path id="wfPathClose" class="wf-ribbon" d="M 560 212 C 635 212, 650 212, 745 212" stroke="url(#wfGradGreen)" stroke-width="5" opacity="0.55"/>
              <path id="wfPathStore" class="wf-ribbon" d="M 745 212 C 830 212, 855 82, 965 82" stroke="url(#wfGradGreen)" stroke-width="4" opacity="0.55"/>
              <path id="wfPathBonn" class="wf-ribbon" d="M 745 212 C 835 212, 860 186, 965 186" stroke="url(#wfGradGreen)" stroke-width="4" opacity="0.55"/>
              <!-- Animated particle streams -->
              <path id="wfAnimTls" class="wf-flow" d="M 65 72 C 95 72, 95 106, 130 106 L 235 106" stroke="#7AA8FF" stroke-width="2.5"/>
              <path id="wfAnimLoop" class="wf-flow" d="M 235 106 C 305 106, 315 162, 395 162" stroke="#7AA8FF" stroke-width="2.5"/>
              <path id="wfAnimSync" class="wf-flow" d="M 395 162 C 465 162, 475 212, 560 212" stroke="#21E46B" stroke-width="2.5"/>
              <path id="wfAnimClose" class="wf-flow" d="M 560 212 C 635 212, 650 212, 745 212" stroke="#21E46B" stroke-width="2.5"/>
              <path id="wfAnimStore" class="wf-flow wf-flow--slow" d="M 745 212 C 830 212, 855 82, 965 82" stroke="#70EE97" stroke-width="2"/>
              <path id="wfAnimBonn" class="wf-flow wf-flow--slow" d="M 745 212 C 835 212, 860 186, 965 186" stroke="#21E46B" stroke-width="2"/>
              <!-- Labels (hoverable groups) -->
              <g data-tip-title="TLS Overlay Ingress" data-tip="All authenticated P2P messages arriving over mutual TLS from XRPL peers (proposals, validations, transactions, SHAMap ledger data).">
                <text x="12" y="66" class="wf-node-lbl">TLS Overlay</text>
                <text x="12" y="83" id="wfValTls" class="wf-node-val wf-node-val--blue">0</text>
              </g>
              <g data-tip-title="Open Tx Pool" data-tip="Transactions currently tracked for the active open ledger: applied candidates plus deferred and held retry transactions.">
                <text x="12" y="136" class="wf-node-lbl">Tx Pool</text>
                <text x="12" y="153" id="wfValPool" class="wf-node-val wf-node-val--lilac">0</text>
              </g>
              <g data-tip-title="Total Ingress" data-tip="Combined volume entering Challenger from the P2P TLS overlay and local transaction pool.">
                <text x="128" y="252" class="wf-node-lbl">Ingress</text>
                <text x="128" y="266" id="wfValIngress" class="wf-node-val">0</text>
              </g>
              <g data-tip-title="Priority Event Loop" data-tip="Two-tier biased event loop that prioritizes consensus ticks, proposals, and validations ahead of bulk transactions, GetLedger, and RPC floods. Shows max stall observed (ms).">
                <text x="235" y="126" class="wf-node-lbl" text-anchor="middle">Priority Loop</text>
                <text x="235" y="142" id="wfValLoop" class="wf-node-val wf-node-val--blue" text-anchor="middle">0ms stall</text>
              </g>
              <g data-tip-title="Unused / Stale Sync Nodes" data-tip="SHAMap nodes discarded because another peer delivered them first or a reply arrived after its peer slot timed out. Low values mean efficient EWMA peer scheduling.">
                <text x="405" y="42" class="wf-node-lbl">Unused / Stale</text>
                <text x="405" y="58" id="wfValUnused" class="wf-node-val wf-node-val--bad">0</text>
              </g>
              <g data-tip-title="Consensus &amp; 6-Shard Sync" data-tip="Off-loop 6-shard SHAMap fetch coordinator that verifies and grafts incoming state/tx tree branches in parallel with 1 in-flight slot per peer.">
                <text x="395" y="182" class="wf-node-lbl" text-anchor="middle">Consensus &amp; Shards</text>
                <text x="395" y="198" id="wfValSync" class="wf-node-val wf-node-val--ok" text-anchor="middle">0 nodes</text>
              </g>
              <g data-tip-title="Held / Deferred Transactions" data-tip="Transactions waiting for account sequence gaps or fee escalation (deferred during Establish or held for retry on the next open ledger). Replay is time-budgeted to 20ms/turn.">
                <text x="570" y="92" class="wf-node-lbl">Held / Deferred</text>
                <text x="570" y="108" id="wfValHeld" class="wf-node-val wf-node-val--warn">0</text>
              </g>
              <g data-tip-title="RCPA &amp; Tx Execution" data-tip="Proposals and validations processed by the RCPA consensus engine alongside multi-pass canonical transaction execution.">
                <text x="560" y="232" class="wf-node-lbl" text-anchor="middle">RCPA + Tx Apply</text>
                <text x="560" y="248" id="wfValRcpa" class="wf-node-val wf-node-val--ok" text-anchor="middle">0 vals</text>
              </g>
              <g data-tip-title="WrongLCL / Peer Timeouts" data-tip="Count of WrongLedger switches (recovering onto the network's preferred ledger) and peer fetch slot timeouts.">
                <text x="755" y="152" class="wf-node-lbl">WrongLCL / Timeouts</text>
                <text x="755" y="168" id="wfValWrong" class="wf-node-val wf-node-val--bad">0</text>
              </g>
              <g data-tip-title="CloseLedger (In-RAM CoW)" data-tip="Time to execute agreed transactions and seal immutable Copy-on-Write SHAMaps in RAM. Disk persistence is offloaded to ledger-writer so consensus continues immediately.">
                <text x="745" y="232" class="wf-node-lbl" text-anchor="middle">CloseLedger (RAM)</text>
                <text x="745" y="248" id="wfValClose" class="wf-node-val wf-node-val--ok" text-anchor="middle">0ms</text>
              </g>
              <g data-tip-title="TxLog (Off-Loop)" data-tip="Dedicated ledger-writer OS thread persisting ledger headers and tx_map trees to the lightweight TxLog (txs.log) without blocking consensus.">
                <text x="975" y="78" class="wf-node-lbl">TxLog (Headers+Tx)</text>
                <text x="975" y="94" id="wfValStore" class="wf-node-val wf-node-val--ok">0ms</text>
              </g>
              <g data-tip-title="Bonneville FlatState" data-tip="Primary flat key-value state engine owning 100% of account state, serving OpenView reads, peer sync pruning, and incremental ledger commits.">
                <text x="975" y="182" class="wf-node-lbl">Bonneville FlatState</text>
                <text x="975" y="198" id="wfValBonn" class="wf-node-val wf-node-val--ok">0ms</text>
              </g>
              <g data-tip-title="Full-Ledger Disk Reloads" data-tip="Cumulative full-ledger load_ledger disk reloads. Should stay 0 in steady state thanks to the 8-snapshot CoW tip cache and O(depth) direct leaf lookups.">
                <text x="998" y="252" class="wf-node-lbl">Disk Reloads</text>
                <text x="998" y="266" id="wfValReloads" class="wf-node-val wf-node-val--ok">0</text>
              </g>
            </svg>
          </div>
          <div class="wf-tiles" id="wfTiles" aria-label="Subsystem sparkline tiles"></div>
        </div>

        <div style="display:flex;align-items:center;justify-content:space-between;margin:14px 0 6px;gap:8px;flex-wrap:wrap">
          <span class="rt-chart__title" style="opacity:.85">Realtime Telemetry Charts <span style="opacity:.65;font-weight:400">(hover for crosshair)</span></span>
          <div class="seg" role="group" aria-label="Chart history window">
            <button type="button" data-win="60" aria-pressed="true">1m</button>
            <button type="button" data-win="120">2m</button>
            <button type="button" data-win="300">5m</button>
          </div>
        </div>
        <div class="rt-charts">
          <div class="rt-chart" data-tip-title="Live Throughput Chart" data-tip="Rolling 60-sample history of inbound overlay messages/sec (blue filled area) and SHAMap nodes applied/sec during sync &amp; catch-up (green line).">
            <div class="rt-chart__head">
              <span class="rt-chart__title">Throughput (Live)<span class="info-dot">?</span></span>
              <div class="rt-chart__legend">
                <span><i style="background:#7AA8FF"></i><b id="chLegMsg">0 msg/s</b></span>
                <span><i style="background:#21E46B"></i><b id="chLegNodes">0 nodes/s</b></span>
              </div>
            </div>
            <canvas id="chartThroughput"></canvas>
          </div>
          <div class="rt-chart" data-tip-title="Critical-Path Latency Chart" data-tip="Rolling 60-sample history of CloseLedger execution (green), off-loop TxLog write (blue), and Bonneville FlatState commit (lilac) in milliseconds.">
            <div class="rt-chart__head">
              <span class="rt-chart__title">Critical-Path Latency<span class="info-dot">?</span></span>
              <div class="rt-chart__legend">
                <span><i style="background:#21E46B"></i><b id="chLegClose">close 0ms</b></span>
                <span><i style="background:#7AA8FF"></i><b id="chLegPersist">write 0ms</b></span>
                <span><i style="background:#A98BFF"></i><b id="chLegBonn">bonn 0ms</b></span>
              </div>
            </div>
            <canvas id="chartLatency"></canvas>
          </div>
          <div class="rt-chart" data-tip-title="Tail Stall &amp; Memory Chart" data-tip="Rolling 60-sample history of main event-loop max stall latency in ms (coral) and process resident memory RSS in MB (yellow). Flat lines mean healthy isolation.">
            <div class="rt-chart__head">
              <span class="rt-chart__title">Tail Stall &amp; Memory<span class="info-dot">?</span></span>
              <div class="rt-chart__legend">
                <span><i style="background:#FF7A52"></i><b id="chLegStall">stall 0ms</b></span>
                <span><i style="background:#E1DB26"></i><b id="chLegRss">0 MB</b></span>
              </div>
            </div>
            <canvas id="chartTailMem"></canvas>
          </div>
        </div>

        <div class="grid g2" style="margin-top:16px">
          <div class="card" data-tip-title="Overlay Waterfall" data-tip="Per-message-type breakdown of inbound P2P frames (Status, Proposals, Validations, Transactions, LedgerData) and live messages/sec rate.">
            <h3 class="h3">Overlay waterfall<span class="info-dot">?</span></h3>
            <div class="fall" id="waterfall"></div>
            <div class="spark" id="msgSpark" aria-label="Overlay messages per second"></div>
          </div>
          <div class="card" data-tip-title="Open Ledger Path" data-tip="Funnel of transactions from first seen through open-ledger queuing, deferral, held retries, and applied candidates, alongside UNL quorum health.">
            <h3 class="h3">Open ledger path<span class="info-dot">?</span></h3>
            <div class="fall" id="txPath"></div>
            <dl class="kv" id="unlKv" style="margin-top:14px"></dl>
          </div>
        </div>
      </section>

      <section id="consensus" class="section">
        <div class="section-head">
          <h2 class="h2">RCPA Consensus State Machine</h2>
          <span class="st" id="consSyncBadge">—</span>
        </div>

        <div class="grid g2">
          <div class="card">
            <h3 class="h3">Round &amp; Quorum State</h3>
            <dl class="kv" style="margin-top:12px" id="consKv"></dl>
          </div>
          <div class="card">
            <h3 class="h3">Avalanche Progression (50% &rarr; 65% &rarr; 75% &rarr; 85%)</h3>
            <p class="small muted" style="margin-top:6px" id="avalancheMeta">—</p>
            <div class="avalanche-bar" id="avalancheBar"></div>
          </div>
        </div>

        <div class="grid g2" style="margin-top:16px">
          <div class="card">
            <h3 class="h3">Active Peer Proposals</h3>
            <div class="tbl-wrap" style="margin-top:10px">
              <table class="t">
                <thead><tr><th>Public Key</th><th>Seq</th><th>Close Time</th><th>TxSet Position</th></tr></thead>
                <tbody id="proposalsBody"></tbody>
              </table>
            </div>
          </div>
          <div class="card">
            <h3 class="h3">Disputed Transactions</h3>
            <div class="tbl-wrap" style="margin-top:10px">
              <table class="t">
                <thead><tr><th>Tx ID</th><th>Our Vote</th><th class="r">Yays</th><th class="r">Nays</th><th>Stage</th></tr></thead>
                <tbody id="disputesBody"></tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="card" style="margin-top:16px">
          <h3 class="h3">Trusted UNL &amp; Validations Received</h3>
          <div class="tbl-wrap" style="margin-top:10px">
            <table class="t">
              <thead><tr><th>Validator Key</th><th>Status</th><th class="r">Ledger Seq</th><th>Ledger Hash</th><th>Full</th><th>Seen</th></tr></thead>
              <tbody id="unlBody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="ledger" class="section">
        <div class="section-head">
          <h2 class="h2">Ledger &amp; 16-Way SHAMap Inspector</h2>
          <span class="st" id="dropsBadge">—</span>
        </div>

        <div class="grid g2">
          <div class="card">
            <h3 class="h3">Last Closed &amp; Validated SHAMap Roots</h3>
            <dl class="kv" style="margin-top:12px" id="shamapKv"></dl>
          </div>
          <div class="card">
            <h3 class="h3">XRP Conservation &amp; Open Ledger</h3>
            <dl class="kv" style="margin-top:12px" id="dropsKv"></dl>
          </div>
        </div>

        <div class="card" style="margin-top:16px">
          <h3 class="h3">Recent Closed Ledgers</h3>
          <div class="tbl-wrap" style="margin-top:10px">
            <table class="t">
              <thead><tr><th class="r">Seq</th><th>Status</th><th>Ledger Hash (LWR\0)</th><th>AccountHash (MLN\0)</th><th class="r">State Leaves</th><th class="r">Tx Leaves</th><th class="r">Burned Drops</th></tr></thead>
              <tbody id="historyBody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="overlay" class="section">
        <div class="section-head">
          <h2 class="h2">P2P Overlay &amp; TLS Peer Table</h2>
          <span class="chip chip--soft mono" id="syncCountsBadge">sync: —</span>
        </div>

        <div class="card">
          <h3 class="h3">Connected Peers</h3>
          <div class="tbl-wrap" style="margin-top:10px">
            <table class="t">
              <thead><tr><th>ID</th><th>Node Public Key (n9...)</th><th>Remote Addr</th><th>Dir</th><th>TLS &amp; Binding</th><th>Proto</th><th>Tracking</th><th class="r">Seq</th><th class="r">RTT</th></tr></thead>
              <tbody id="peersBody"></tbody>
            </table>
          </div>
        </div>

        <div class="card" style="margin-top:16px">
          <h3 class="h3">Overlay Message Counters</h3>
          <div class="tbl-wrap" style="margin-top:10px">
            <table class="t">
              <thead><tr><th>Message Type</th><th class="r">RX Count</th><th class="r">TX Count</th></tr></thead>
              <tbody id="msgCountersBody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="amendments" class="section">
        <div class="section-head">
          <h2 class="h2">Amendment Matrix &amp; Flag-Ledger 256 Countdown</h2>
          <div class="toolbar" id="amendFilterBar">
            <button type="button" class="chip" data-am="all" aria-pressed="true">All</button>
            <button type="button" class="chip" data-am="enabled">Enabled</button>
            <button type="button" class="chip" data-am="majority">Majority</button>
            <button type="button" class="chip" data-am="vetoed">Vetoed</button>
            <button type="button" class="chip" data-am="pending">Pending</button>
          </div>
        </div>

        <div class="card">
          <div class="section-head" style="margin-bottom:8px">
            <span class="small" id="flagText">Flag progress —</span>
            <span class="small mono" id="flagSeqs">—</span>
          </div>
          <div class="progress"><i id="flagBar" style="width:0%"></i></div>
        </div>

        <div class="card" style="margin-top:16px">
          <div class="tbl-wrap">
            <table class="t">
              <thead><tr><th>Amendment</th><th>ID (SHA-512Half)</th><th>Status</th><th>96-Set</th><th class="r">Votes / Threshold</th><th>Majority Time</th></tr></thead>
              <tbody id="amendmentsBody"></tbody>
            </table>
          </div>
        </div>
      </section>

      <section id="nodestore" class="section">
        <div class="section-head">
          <h2 class="h2">NodeStore &amp; Engine Stats</h2>
          <a class="chip" href="/metrics" target="_blank" rel="noopener">Open Prometheus /metrics</a>
        </div>
        <div class="card">
          <dl class="kv" id="nodestoreKv"></dl>
        </div>
      </section>

      <section id="rpc" class="section">
        <div class="section-head">
          <h2 class="h2">Interactive JSON-RPC Inspector (POST /)</h2>
          <div class="toolbar" id="rpcPresets">
            <button type="button" class="chip" data-method="server_info" data-params="{}">server_info</button>
            <button type="button" class="chip" data-method="consensus_info" data-params="{}">consensus_info</button>
            <button type="button" class="chip" data-method="ledger" data-params='{"ledger_index":"validated","transactions":true}'>ledger</button>
            <button type="button" class="chip" data-method="account_info" data-params='{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index":"validated"}'>account_info</button>
            <button type="button" class="chip" data-method="feature" data-params="{}">feature</button>
            <button type="button" class="chip" data-method="submit" data-params='{"tx_blob":""}'>submit</button>
          </div>
        </div>

        <div class="grid g2">
          <div class="card">
            <form id="rpcForm">
              <div style="margin-bottom:14px">
                <label class="small" for="rpcMethod"><b>Method</b></label>
                <select id="rpcMethod" class="input" style="margin-top:6px">
                  <option value="server_info">server_info</option>
                  <option value="consensus_info">consensus_info</option>
                  <option value="ledger" selected>ledger</option>
                  <option value="account_info">account_info</option>
                  <option value="submit">submit</option>
                  <option value="feature">feature</option>
                </select>
              </div>
              <div style="margin-bottom:14px">
                <label class="small" for="rpcParams"><b>Params JSON Object</b></label>
                <textarea id="rpcParams" class="input" style="margin-top:6px">{"ledger_index":"validated","transactions":true}</textarea>
              </div>
              <button type="submit" class="btn btn--green">Send JSON-RPC Request</button>
            </form>
          </div>
          <div class="card">
            <div class="section-head" style="margin-bottom:10px">
              <h3 class="h3">Response</h3>
              <span class="small mono muted" id="rpcStatus">ready</span>
            </div>
            <pre class="prebox" id="rpcOutput">{}</pre>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>

<script>
(function(){
  "use strict";
  let pollMs = 2000;
  let timerId = null;
  let lastSnap = null;
  let amendMode = "all";
  let prevCounters = null;
  let prevPollAt = 0;
  let lastRateSnap = null;
  let lastRates = {};
  const rateSamples = [];
  let wfUnit = "count";
  let prevNodesApplied = null;
  let lastAmendKey = "";
  let pollInFlight = false;
  let sseSource = null;
  const tileDom = {};
  const MAX_HIST = 300;
  let chartWindow = 60;
  const chartState = {};
  const hist = {
    ts: [],
    msgS: [], nodesS: [], closeMs: [], persistMs: [], bonnMs: [],
    stallMs: [], rssMb: [], txPool: [], roundMs: []
  };
  function pushHist(arr, val){
    arr.push(Number.isFinite(val) ? Math.max(0, val) : 0);
    if(arr.length > MAX_HIST) arr.shift();
  }
  function pushTs(){
    const d = new Date();
    const s = String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0") + ":" + String(d.getSeconds()).padStart(2, "0");
    hist.ts.push(s);
    if(hist.ts.length > MAX_HIST) hist.ts.shift();
  }
  function fmtNum(n){
    n = Number(n) || 0;
    if(n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if(n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return String(Math.round(n));
  }
  function fmtWf(val, denom){
    if(wfUnit === "pct"){
      if(!denom || denom <= 0) return "0.0%";
      return ((val * 100) / denom).toFixed(1) + "%";
    }
    return fmtNum(val);
  }
  function fmtAxisVal(v, unit){
    if(v >= 1e6) return (v / 1e6).toFixed(1) + "M" + (unit || "");
    if(v >= 1e3) return (v / 1e3).toFixed(1) + "k" + (unit || "");
    if(v >= 10 || v === 0) return Math.round(v) + (unit || "");
    return v.toFixed(1) + (unit || "");
  }
  function drawSmoothPath(ctx, pts){
    if(pts.length < 2) return;
    ctx.moveTo(pts[0].x, pts[0].y);
    for(let i = 0; i < pts.length - 1; i++){
      const p0 = pts[i > 0 ? i - 1 : i];
      const p1 = pts[i];
      const p2 = pts[i + 1];
      const p3 = pts[i + 2 < pts.length ? i + 2 : i + 1];
      const cp1x = p1.x + (p2.x - p0.x) / 6;
      const cp1y = p1.y + (p2.y - p0.y) / 6;
      const cp2x = p2.x - (p3.x - p1.x) / 6;
      const cp2y = p2.y - (p3.y - p1.y) / 6;
      ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, p2.x, p2.y);
    }
  }
  const canvasSizeObs = typeof ResizeObserver !== "undefined" ? new ResizeObserver(function(entries){
    entries.forEach(function(entry){
      const cv = entry.target;
      const cr = entry.contentRect;
      if(cr && cr.width > 0 && cr.height > 0){
        cv._cw = cr.width;
        cv._ch = cr.height;
      }
    });
  }) : null;
  function drawSeriesCanvas(canvas, seriesList, fillFirst, opts){
    if(!canvas || !canvas.getContext) return;
    opts = opts || {};
    const interactive = !!opts.interactive;
    const win = opts.window || (interactive ? chartWindow : 60);
    if(canvasSizeObs && !canvas._sized){
      canvas._sized = true;
      canvasSizeObs.observe(canvas);
    }
    if(interactive && canvas.id){
      let st = chartState[canvas.id];
      if(!st){
        st = chartState[canvas.id] = { hoverX: null, hoverRaf: 0, seriesList: seriesList, fillFirst: fillFirst, opts: opts };
        canvas.style.cursor = "crosshair";
        canvas.addEventListener("mousemove", function(ev){
          const r = canvas.getBoundingClientRect();
          st.hoverX = ev.clientX - r.left;
          if(!st.hoverRaf){
            st.hoverRaf = requestAnimationFrame(function(){
              st.hoverRaf = 0;
              drawSeriesCanvas(canvas, st.seriesList, st.fillFirst, st.opts);
            });
          }
        });
        canvas.addEventListener("mouseleave", function(){
          st.hoverX = null;
          if(!st.hoverRaf){
            st.hoverRaf = requestAnimationFrame(function(){
              st.hoverRaf = 0;
              drawSeriesCanvas(canvas, st.seriesList, st.fillFirst, st.opts);
            });
          }
        });
      } else {
        st.seriesList = seriesList;
        st.fillFirst = fillFirst;
        st.opts = opts;
      }
    }
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(120, canvas._cw || canvas.clientWidth || 300);
    const h = Math.max(24, canvas._ch || canvas.clientHeight || 100);
    canvas._cw = w;
    canvas._ch = h;
    if(canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)){
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const padL = interactive ? 40 : 2;
    const padR = interactive ? 8 : 2;
    const padT = interactive ? 10 : 5;
    const padB = interactive ? 8 : 3;
    const plotW = Math.max(20, w - padL - padR);
    const plotH = Math.max(8, h - padT - padB);

    // Subtle horizontal gridlines + Y-axis labels on interactive charts
    ctx.strokeStyle = "rgba(240,243,247,0.08)";
    ctx.lineWidth = 1;
    const gridRows = interactive ? [0, 0.5, 1] : [0.5, 1];
    ctx.beginPath();
    gridRows.forEach(function(frac){
      const gy = Math.round(padT + plotH * frac) + 0.5;
      ctx.moveTo(padL, gy);
      ctx.lineTo(w - padR, gy);
    });
    ctx.stroke();

    const anyShared = seriesList.some(function(s){ return !!s.sharedScale; });
    let firstRawMax = 0;
    seriesList.forEach(function(s, i){
      if(i === 0 || (anyShared && s.sharedScale)){
        const sl = (s.data || []).slice(-win);
        for(let k = 0; k < sl.length; k++){ if(sl[k] > firstRawMax) firstRawMax = sl[k]; }
      }
    });
    const firstMax = Math.max(1, firstRawMax * 1.12);
    if(interactive){
      ctx.fillStyle = "rgba(200,210,225,0.52)";
      ctx.font = "10px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      const unit = (seriesList[0] && seriesList[0].unit) || "";
      ctx.fillText(fmtAxisVal(firstMax, unit), padL - 5, padT + 2);
      ctx.fillText(fmtAxisVal(firstMax * 0.5, unit), padL - 5, padT + plotH * 0.5);
      ctx.fillText("0", padL - 5, padT + plotH - 1);
    }

    const hoverX = (interactive && canvas.id && chartState[canvas.id]) ? chartState[canvas.id].hoverX : null;
    const stepX = plotW / Math.max(1, win - 1);
    let hoverIdx = null;
    let hoverPxX = null;
    const hoverReadouts = [];

    seriesList.forEach(function(s, idx){
      const full = s.data || [];
      const arr = full.slice(-win);
      if(arr.length < 2) return;
      const rawMax = arr.reduce(function(m, v){ return Math.max(m, v); }, 0);
      const maxVal = s.sharedScale ? firstMax : Math.max(1, rawMax * 1.12);
      const startX = padL + plotW - (arr.length - 1) * stepX;

      const pts = arr.map(function(v, i){
        return {
          x: startX + i * stepX,
          y: padT + plotH * (1 - Math.min(1, v / maxVal)),
          v: v
        };
      });

      if(fillFirst && idx === 0){
        ctx.save();
        ctx.beginPath();
        drawSmoothPath(ctx, pts);
        ctx.lineTo(pts[pts.length - 1].x, padT + plotH);
        ctx.lineTo(pts[0].x, padT + plotH);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
        grad.addColorStop(0, s.fill || "rgba(33,228,107,0.28)");
        grad.addColorStop(1, "rgba(20,20,20,0.0)");
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.restore();
      }

      ctx.beginPath();
      drawSmoothPath(ctx, pts);
      ctx.strokeStyle = s.color;
      ctx.lineWidth = s.width || 1.85;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.stroke();

      // Glowing live head dot on newest sample
      const last = pts[pts.length - 1];
      if(interactive && last){
        ctx.save();
        ctx.beginPath();
        ctx.arc(last.x, last.y, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = s.color;
        ctx.fill();
        ctx.beginPath();
        ctx.arc(last.x, last.y, 6, 0, Math.PI * 2);
        ctx.strokeStyle = s.color;
        ctx.globalAlpha = 0.35;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.restore();
      }

      if(hoverX !== null && hoverX >= padL && hoverX <= w - padR){
        const ci = Math.max(0, Math.min(pts.length - 1, Math.round((hoverX - startX) / stepX)));
        const hp = pts[ci];
        if(hp){
          if(hoverIdx === null){
            hoverIdx = arr.length - 1 - ci;
            hoverPxX = hp.x;
          }
          hoverReadouts.push({ label: s.label || "", val: hp.v, unit: s.unit || "", color: s.color, x: hp.x, y: hp.y });
        }
      }
    });

    // Draw interactive hover crosshair + snapped rings + readout pill
    if(hoverPxX !== null && hoverReadouts.length > 0){
      ctx.save();
      ctx.setLineDash([3, 3]);
      ctx.strokeStyle = "rgba(240,243,247,0.35)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(Math.round(hoverPxX) + 0.5, padT);
      ctx.lineTo(Math.round(hoverPxX) + 0.5, padT + plotH);
      ctx.stroke();
      ctx.setLineDash([]);

      hoverReadouts.forEach(function(r){
        ctx.beginPath();
        ctx.arc(r.x, r.y, 4, 0, Math.PI * 2);
        ctx.fillStyle = "#141414";
        ctx.fill();
        ctx.strokeStyle = r.color;
        ctx.lineWidth = 2;
        ctx.stroke();
      });

      const tsLabel = hist.ts.length > hoverIdx ? hist.ts[hist.ts.length - 1 - hoverIdx] : "";
      const textParts = (tsLabel ? [tsLabel] : []).concat(hoverReadouts.map(function(r){
        return (r.label ? r.label + " " : "") + fmtAxisVal(r.val, r.unit);
      }));
      const pillText = textParts.join(" · ");
      ctx.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
      const tw = ctx.measureText(pillText).width + 14;
      const bx = Math.max(padL + 2, Math.min(w - padR - tw - 2, hoverPxX - tw / 2));
      const by = padT + 2;
      ctx.fillStyle = "rgba(20,20,20,0.92)";
      ctx.strokeStyle = "rgba(240,243,247,0.22)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.rect(bx, by, tw, 18);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#F0F3F7";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillText(pillText, bx + 7, by + 9.5);
      ctx.restore();
    }
  }

  function byId(id){ return document.getElementById(id); }
  function clearEl(el){ while(el.firstChild){ el.removeChild(el.firstChild); } }
  function el(tag, cls, txt){
    const n = document.createElement(tag);
    if(cls) n.className = cls;
    if(txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }
  function statusSpan(cls, txt){
    const s = el("span", "st " + cls, txt);
    return s;
  }
  function shortHex(s, head, tail){
    if(!s || s.length <= head + tail + 3) return s || "—";
    return s.slice(0, head) + "..." + s.slice(-tail);
  }
  function renderKv(container, rows){
    let sig = "";
    for(let i = 0; i < rows.length; i++){
      sig += rows[i][0] + "\x1f" + rows[i][1] + "\x1e";
    }
    if(container._lastSig === sig) return;
    container._lastSig = sig;
    const frag = document.createDocumentFragment();
    rows.forEach(function(pair){
      frag.appendChild(el("dt", "", pair[0]));
      frag.appendChild(el("dd", pair[2] ? "mono wrap-break" : "wrap-break", pair[1]));
    });
    clearEl(container);
    container.appendChild(frag);
  }
  function renderIfChanged(container, sig, buildFn){
    if(container._lastSig === sig) return;
    container._lastSig = sig;
    const frag = document.createDocumentFragment();
    buildFn(frag);
    clearEl(container);
    container.appendChild(frag);
  }
  function filterMatch(text){
    const q = (byId("globalFilter").value || "").trim().toLowerCase();
    if(!q) return true;
    return String(text || "").toLowerCase().indexOf(q) !== -1;
  }

  function renderTelemetry(snap){
    lastSnap = snap;
    const node = snap.node || {};
    const cons = snap.consensus || {};
    const ledg = snap.ledger || {};
    const ov = snap.overlay || {};
    const am = snap.amendments || {};
    const ns = snap.nodestore || {};

    byId("heroTitle").textContent = node.build_version || "xrpl-validator";
    byId("heroSubtitle").textContent =
      "Node " + (node.pubkey_node || "—") +
      " | RPC " + (node.rpc_addr || "disabled") +
      " | Peer " + (node.peer_addr || "—");

    const stEl = byId("heroServerState");
    stEl.className = "st " + (node.server_state === "validating" ? "st--on" : node.server_state === "proposing" ? "st--run" : "st--warn");
    stEl.textContent = node.server_state || "unknown";

    byId("heroTransport").textContent = "transport: " + (ov.transport_mode || node.transport_mode || "plain");
    byId("heroUptime").textContent = "uptime: " + (node.uptime_s || 0) + "s";

    byId("sideNodeState").textContent = (node.server_state || "node") + " (q=" + (node.quorum || 0) + ")";
    byId("sideNodeKey").textContent = node.pubkey_node || "—";
    byId("nodeAvatar").textContent = (node.pubkey_node || "XR").slice(0, 2).toUpperCase();

    const valSeq = ledg.validated ? ledg.validated.ledger_seq : 0;
    byId("kpiValidatedSeq").textContent = "#" + valSeq;
    byId("kpiCompleteLedgers").textContent = "complete: " + (node.complete_ledgers || "empty");
    byId("navSeq").textContent = "#" + valSeq;

    byId("kpiPhase").textContent = cons.phase || "—";
    byId("kpiRoundMeta").textContent = "mode: " + (cons.mode || "—") + " | " + (cons.round_duration_ms || 0) + "ms";
    byId("navPhase").textContent = cons.phase || "—";

    byId("kpiPeers").textContent = (ov.peer_count || 0) + " (" + (ov.tls_peer_count || 0) + " TLS)";
    const mc = ov.message_counters || {};
    byId("kpiMsgTotals").textContent = "rx " + (mc.rx_total || 0) + " / tx " + (mc.tx_total || 0);
    byId("navPeers").textContent = String(ov.peer_count || 0);

    const amSum = am.summary || {};
    const flag = am.flag_ledger || {};
    byId("kpiAmends").textContent = (amSum.mainnet_96_enabled || 0) + " / " + (amSum.mainnet_96_total || 96);
    byId("kpiFlagCountdown").textContent = "next flag #" + (flag.next_flag_seq || 256) + " (" + (flag.ledgers_until_flag || 0) + " left)";
    byId("navAmends").textContent = (amSum.mainnet_96_enabled || 0) + "/96";
    byId("navDrops").textContent = ledg.drops_conserved ? "OK" : "ERR";
    byId("navStore").textContent = String(ns.object_count || 0);

    // Consensus section
    const syncBadge = byId("consSyncBadge");
    syncBadge.className = "st " + (cons.synched ? "st--on" : "st--bad");
    syncBadge.textContent = cons.synched ? ("synched · " + (cons.mode || "")) : "WrongLedger";

    renderKv(byId("consKv"), [
      ["Phase / State", (cons.phase || "—") + (cons.consensus_state ? " (" + cons.consensus_state + ")" : ""), false],
      ["Target Ledger Seq", "#" + (cons.ledger_seq || 0), false],
      ["Prev Ledger Hash", cons.prev_ledger_hash || "—", true],
      ["Propose Seq", cons.propose_seq !== null && cons.propose_seq !== undefined ? String(cons.propose_seq) : "open", false],
      ["Round Duration", (cons.round_duration_ms || 0) + " ms (prev " + (cons.prev_round_ms || 0) + " ms)", false],
      ["Converge %", (cons.converge_percent || 0) + "%", false],
      ["Close Resolution", (cons.close_resolution_s || 10) + "s (time consensus: " + (cons.have_time_consensus ? "yes" : "no") + ", offset: " + (cons.clock_offset_s || 0) + "s)", false],
      ["UNL Quorum", (cons.lcl_validations_count || 0) + " / " + (cons.unl_quorum || 0) + " required (UNL " + (cons.unl_size || 0) + ", laggards " + (cons.laggards_count || 0) + ", offline " + (cons.offline_count || 0) + ")", false]
    ]);

    const thresh = cons.avalanche_thresholds || {};
    const tvList = cons.trusted_validators || [];
    const hashCounts = {};
    let topHashCount = 0;
    let onlineTv = 0;
    tvList.forEach(function(v){
      if(v.online) onlineTv++;
      if(v.latest_hash){
        hashCounts[v.latest_hash] = (hashCounts[v.latest_hash] || 0) + 1;
        if(hashCounts[v.latest_hash] > topHashCount) topHashCount = hashCounts[v.latest_hash];
      }
    });
    const unlDenom = Math.max(1, cons.unl_size || tvList.length);
    const unlAgreePct = tvList.length > 0 ? Math.round((topHashCount / unlDenom) * 100) : 0;
    byId("avalancheMeta").textContent =
      "UNL agreement: " + topHashCount + "/" + (cons.unl_size || tvList.length) + " (" + unlAgreePct + "%)" +
      " | Avalanche stage: " + (cons.close_time_avalanche_state || "Init") +
      " | min_consensus=" + (thresh.min_consensus_pct || 80) + "% | ct_consensus=" + (thresh.av_ct_consensus_pct || 75) + "%";

    const avBar = byId("avalancheBar");
    const avStages = thresh.stages || [];
    const avSig = (cons.close_time_avalanche_state || "") + "|" + avStages.length;
    renderIfChanged(avBar, avSig, function(frag){
      avStages.forEach(function(st){
        const box = el("div", "avalanche-step" + (st.stage === cons.close_time_avalanche_state ? " is-active" : ""));
        box.setAttribute("data-tip-title", "RCPA Avalanche Stage · " + st.stage);
        box.setAttribute("data-tip", "Protocol escalation threshold required at this stage (Init 50% -> Mid 65% -> Late 75% -> Stuck 85%). Staying in Init means fast consensus convergence.");
        box.appendChild(el("div", "small muted", st.stage + " (>= " + st.time_pct + "% time)"));
        box.appendChild(el("div", "h3", "min " + st.required_pct + "% threshold"));
        frag.appendChild(box);
      });
    });

    const propBody = byId("proposalsBody");
    const props = (cons.proposals || []).filter(function(p){ return filterMatch(p.public_key + " " + p.position); });
    const propSig = props.map(function(p){ return p.public_key + ":" + p.propose_seq + ":" + p.close_time + ":" + p.position + ":" + (p.is_bow_out ? 1 : 0); }).join("|");
    renderIfChanged(propBody, propSig, function(frag){
      if(props.length === 0){
        const tr = el("tr"); const td = el("td", "muted", "No active peer proposals in current round."); td.colSpan = 4; tr.appendChild(td); frag.appendChild(tr);
      } else {
        props.forEach(function(p){
          const tr = el("tr");
          tr.appendChild(el("td", "mono", shortHex(p.public_key, 10, 6)));
          tr.appendChild(el("td", "", p.is_bow_out ? "LEAVE" : String(p.propose_seq)));
          tr.appendChild(el("td", "", String(p.close_time)));
          tr.appendChild(el("td", "mono", shortHex(p.position, 10, 8)));
          frag.appendChild(tr);
        });
      }
    });

    const dispBody = byId("disputesBody");
    const disps = (cons.disputes || []).filter(function(d){ return filterMatch(d.tx_id + " " + d.avalanche_state); });
    const dispSig = disps.map(function(d){ return d.tx_id + ":" + (d.our_vote ? 1 : 0) + ":" + d.yays + ":" + d.nays + ":" + d.avalanche_state + ":" + d.current_vote_counter; }).join("|");
    renderIfChanged(dispBody, dispSig, function(frag){
      if(disps.length === 0){
        const tr = el("tr"); const td = el("td", "muted", "No disputed transactions in current round."); td.colSpan = 5; tr.appendChild(td); frag.appendChild(tr);
      } else {
        disps.forEach(function(d){
          const tr = el("tr");
          tr.appendChild(el("td", "mono", shortHex(d.tx_id, 10, 8)));
          const tdVote = el("td"); tdVote.appendChild(statusSpan(d.our_vote ? "st--on" : "st--bad", d.our_vote ? "YES" : "NO")); tr.appendChild(tdVote);
          tr.appendChild(el("td", "r", String(d.yays)));
          tr.appendChild(el("td", "r", String(d.nays)));
          tr.appendChild(el("td", "", d.avalanche_state + " (" + d.current_vote_counter + ")"));
          frag.appendChild(tr);
        });
      }
    });

    const unlBody = byId("unlBody");
    const unlRows = (cons.trusted_validators || []).filter(function(u){ return filterMatch(u.public_key + " " + (u.latest_hash || "")); });
    const unlSig = unlRows.map(function(u){ return u.public_key + ":" + (u.online ? 1 : 0) + ":" + u.latest_seq + ":" + u.latest_hash + ":" + u.seen_time; }).join("|");
    renderIfChanged(unlBody, unlSig, function(frag){
      if(unlRows.length === 0){
        const tr = el("tr"); const td = el("td", "muted", "No trusted UNL validators configured."); td.colSpan = 6; tr.appendChild(td); frag.appendChild(tr);
      } else {
        unlRows.forEach(function(u){
          const tr = el("tr");
          tr.appendChild(el("td", "mono", u.public_key));
          const tdSt = el("td"); tdSt.appendChild(statusSpan(u.online ? "st--on" : "st--warn", u.online ? "online" : "stale/offline")); tr.appendChild(tdSt);
          tr.appendChild(el("td", "r", u.latest_seq !== null && u.latest_seq !== undefined ? String(u.latest_seq) : "—"));
          tr.appendChild(el("td", "mono", shortHex(u.latest_hash, 10, 8)));
          tr.appendChild(el("td", "", u.is_full === null || u.is_full === undefined ? "—" : (u.is_full ? "full" : "partial")));
          tr.appendChild(el("td", "", u.seen_time !== null && u.seen_time !== undefined ? String(u.seen_time) : "—"));
          frag.appendChild(tr);
        });
      }
    });

    // Ledger & SHAMap section
    const dropsBadge = byId("dropsBadge");
    dropsBadge.className = "st " + (ledg.drops_conserved ? "st--on" : "st--bad");
    dropsBadge.textContent = ledg.drops_conserved ? "XRP conservation invariant holds" : "XRP conservation violation";

    const lcl = ledg.lcl || {};
    const val = ledg.validated || {};
    renderKv(byId("shamapKv"), [
      ["LCL Seq / Hash (LWR\\0)", "#" + (lcl.ledger_seq || 0) + " · " + (lcl.ledger_hash || "—"), true],
      ["Parent Hash", lcl.parent_hash || "—", true],
      ["AccountHash (MLN\\0)", (lcl.account_hash || "—") + " (" + (lcl.state_leaf_count || 0) + " leaves)", true],
      ["TransactionHash (SND\\0)", (lcl.tx_hash || "—") + " (" + (lcl.tx_leaf_count || 0) + " leaves)", true],
      ["Validated Seq / Hash", "#" + (val.ledger_seq || 0) + " · " + (val.ledger_hash || "—"), true],
      ["Close Time / Res", (lcl.close_time || 0) + "s / " + (lcl.close_time_resolution || 10) + "s (agreed: " + (lcl.close_agreed ? "yes" : "no") + ")", false]
    ]);

    const open = ledg.open || {};
    const fees = open.fees || {};
    renderKv(byId("dropsKv"), [
      ["Initial Genesis Drops", String(ledg.initial_drops || 0), true],
      ["Current Total Drops", String(ledg.total_drops || 0), true],
      ["Total Burned Drops", String(ledg.total_burned_drops || 0) + " (last close: " + (ledg.last_burned_drops || 0) + ")", true],
      ["Open Ledger Seq", "#" + (open.seq || 0), false],
      ["Open / Deferred / Held", (open.candidate_tx_count || 0) + " open · " + (open.deferred_tx_count || 0) + " deferred · " + (open.held_tx_count || 0) + " held · " + (open.seen_tx_count || 0) + " seen", false],
      ["Fee Schedule (drops)", "base=" + (fees.base_drops || 10) + " reserve=" + (fees.reserve_base_drops || 0) + " inc=" + (fees.reserve_increment_drops || 0), false]
    ]);

    const histBody = byId("historyBody");
    const histRows = (ledg.history || []).filter(function(h){ return filterMatch(h.ledger_seq + " " + h.ledger_hash + " " + h.account_hash); });
    const histSig = histRows.map(function(h){ return h.ledger_seq + ":" + (h.validated ? 1 : 0) + ":" + h.burned_drops; }).join("|");
    renderIfChanged(histBody, histSig, function(frag){
      histRows.forEach(function(h){
        const tr = el("tr");
        tr.appendChild(el("td", "r", "#" + h.ledger_seq));
        const tdS = el("td"); tdS.appendChild(statusSpan(h.validated ? "st--on" : "st--open", h.validated ? "validated" : "closed")); tr.appendChild(tdS);
        tr.appendChild(el("td", "mono", shortHex(h.ledger_hash, 12, 8)));
        tr.appendChild(el("td", "mono", shortHex(h.account_hash, 12, 8)));
        tr.appendChild(el("td", "r", String(h.state_leaf_count)));
        tr.appendChild(el("td", "r", String(h.tx_leaf_count)));
        tr.appendChild(el("td", "r", String(h.burned_drops)));
        frag.appendChild(tr);
      });
    });

    // Overlay & TLS
    const syncInfo = ov.sync || {};
    byId("syncCountsBadge").textContent = "sync pending: " + (syncInfo.pending_ledgers_count || 0) + " ledgers / " + (syncInfo.pending_tx_sets_count || 0) + " txsets";
    const peersBody = byId("peersBody");
    const peerRows = (ov.peers || []).filter(function(p){ return filterMatch(p.public_key + " " + p.addr + " " + p.session_cookie_binding); });
    const peerSig = peerRows.map(function(p){ return p.id + ":" + p.tracking + ":" + p.ledger_seq + ":" + p.latency_ms; }).join("|");
    renderIfChanged(peersBody, peerSig, function(frag){
      if(peerRows.length === 0){
        const tr = el("tr"); const td = el("td", "muted", "No connected overlay peers."); td.colSpan = 9; tr.appendChild(td); frag.appendChild(tr);
      } else {
        peerRows.forEach(function(p){
          const tr = el("tr");
          tr.appendChild(el("td", "mono", p.id));
          tr.appendChild(el("td", "mono", shortHex(p.public_key, 12, 6)));
          tr.appendChild(el("td", "mono", p.addr));
          tr.appendChild(el("td", "", p.direction));
          const tdTls = el("td"); tdTls.appendChild(statusSpan(p.tls ? "st--on" : "st--warn", p.tls ? (p.tls_version || "TLS") + " · " + p.session_cookie_binding : p.session_cookie_binding)); tr.appendChild(tdTls);
          tr.appendChild(el("td", "mono", p.protocol_version));
          tr.appendChild(el("td", "", p.tracking));
          tr.appendChild(el("td", "r", p.ledger_seq !== null && p.ledger_seq !== undefined ? String(p.ledger_seq) : "—"));
          tr.appendChild(el("td", "r", p.latency_ms !== null && p.latency_ms !== undefined ? p.latency_ms + "ms" : "—"));
          frag.appendChild(tr);
        });
      }
    });

    const mcBody = byId("msgCountersBody");
    const rxMap = mc.rx || {};
    const txMap = mc.tx || {};
    const keys = Object.keys(Object.assign({}, rxMap, txMap)).sort().filter(filterMatch);
    const mcSig = keys.map(function(k){ return k + ":" + (rxMap[k] || 0) + ":" + (txMap[k] || 0); }).join("|");
    renderIfChanged(mcBody, mcSig, function(frag){
      keys.forEach(function(k){
        const tr = el("tr");
        tr.appendChild(el("td", "mono", k));
        tr.appendChild(el("td", "r", String(rxMap[k] || 0)));
        tr.appendChild(el("td", "r", String(txMap[k] || 0)));
        frag.appendChild(tr);
      });
    });

    // Amendments & Flag 256
    const pct = Math.min(100, Math.round(((flag.progress_in_period || 0) / 256) * 100));
    byId("flagBar").style.width = pct + "%";
    byId("flagText").textContent =
      "Window progress: " + (flag.progress_in_period || 0) + "/256 ledgers (" + pct + "%)" +
      (flag.is_voting_ledger ? " · VOTING LEDGER ACTIVE" : flag.is_flag_ledger ? " · FLAG LEDGER" : "");
    byId("flagSeqs").textContent =
      "LCL #" + (flag.current_lcl_seq || 1) + " -> Next Flag #" + (flag.next_flag_seq || 256) + " (" + (flag.ledgers_until_flag || 0) + " remaining)";

    const amendKey = amendMode + "|" + (byId("globalFilter").value || "") + "|" +
      (amSum.enabled_count || 0) + "|" + (amSum.majority_count || 0) + "|" + (amSum.vetoed_count || 0) + "|" + ((am.items || []).length);
    if(amendKey !== lastAmendKey){
      lastAmendKey = amendKey;
      const amBody = byId("amendmentsBody");
      clearEl(amBody);
      const frag = document.createDocumentFragment();
      (am.items || []).filter(function(item){
        if(amendMode === "enabled" && !item.enabled) return false;
        if(amendMode === "majority" && item.majority === null) return false;
        if(amendMode === "vetoed" && !item.vetoed) return false;
        if(amendMode === "pending" && item.enabled) return false;
        return filterMatch((item.name || "") + " " + item.id);
      }).forEach(function(item){
        const tr = el("tr");
        tr.appendChild(el("td", "", item.name || "(unnamed)"));
        tr.appendChild(el("td", "mono", shortHex(item.id, 12, 8)));
        const tdSt = el("td");
        if(item.enabled) tdSt.appendChild(statusSpan("st--on", "enabled"));
        else if(item.majority !== null && item.majority !== undefined) tdSt.appendChild(statusSpan("st--run", "majority"));
        else if(item.vetoed) tdSt.appendChild(statusSpan("st--bad", "vetoed"));
        else if(item.obsolete) tdSt.appendChild(statusSpan("st--warn", "obsolete"));
        else tdSt.appendChild(statusSpan("st--open", item.supported ? "supported" : "unsupported"));
        tr.appendChild(tdSt);
        tr.appendChild(el("td", "", item.in_mainnet_96 ? "96-set" : "extra"));
        const votesStr = (item.count !== null && item.count !== undefined) ? (item.count + " / " + (item.threshold || 0) + " (" + (item.validations || 0) + ")") : "—";
        tr.appendChild(el("td", "r", votesStr));
        tr.appendChild(el("td", "", item.majority !== null && item.majority !== undefined ? String(item.majority) : "—"));
        frag.appendChild(tr);
      });
      amBody.appendChild(frag);
    }

    // NodeStore
    renderKv(byId("nodestoreKv"), [
      ["Backend", ns.backend || "—", false],
      ["Path", ns.path || "(in-memory)", true],
      ["Indexed Objects", String(ns.object_count || 0), false],
      ["LRU Cache", "hits=" + (ns.cache_hits || 0) + " misses=" + (ns.cache_misses || 0) + " ratio=" + (((ns.cache_hit_ratio || 0) * 100).toFixed(1)) + "% (" + (ns.cache_len || 0) + "/" + (ns.cache_capacity || 0) + ")", false],
      ["Tx Log", "txs.log=" + (ns.log_bytes || 0) + " B | Bonneville seq=" + (ns.bonneville_latest_seq || 0), false],
      ["In-Memory Caches", "snapshots=" + (ns.in_memory_snapshots || 0) + " | tx_sets=" + (ns.cached_tx_sets || 0), false]
    ]);
    renderOperator(snap);
  }

  function pipeCell(parent, label, value, delta){
    const box = el("div");
    box.appendChild(el("div", "k", label));
    box.appendChild(el("div", "v mono", value));
    box.appendChild(el("div", "d mono", delta));
    parent.appendChild(box);
  }
  function fallRow(parent, label, count, maxCount, rate){
    const row = el("div", "fall-row");
    row.appendChild(el("span", "", label));
    const bar = el("div", "bar");
    const fill = el("i");
    const pct = maxCount > 0 ? Math.max(2, Math.round((count / maxCount) * 100)) : 0;
    fill.style.width = pct + "%";
    bar.appendChild(fill);
    row.appendChild(bar);
    row.appendChild(el("span", "mono", rate));
    parent.appendChild(row);
  }
  function counterOf(map, key){
    if(!map || map[key] === undefined || map[key] === null) return 0;
    return Number(map[key]) || 0;
  }
  function renderOperator(snap){
    const node = snap.node || {};
    const cons = snap.consensus || {};
    const ledg = snap.ledger || {};
    const ov = snap.overlay || {};
    const open = ledg.open || {};
    const validated = ledg.validated ? ledg.validated.ledger_seq : 0;
    const lcl = ledg.lcl ? ledg.lcl.ledger_seq : 0;
    const openSeq = open.seq || 0;
    const acquiring = (cons.acquiring_ledgers || []).length;
    const pending = ov.sync ? (ov.sync.pending_ledgers_count || 0) : 0;
    const pipe = byId("ledgerPipe");
    clearEl(pipe);
    pipeCell(pipe, "Validated", "#" + validated, node.server_state || "—");
    pipeCell(pipe, "Last closed", "#" + lcl, (lcl - validated >= 0 ? "+" : "") + (lcl - validated));
    pipeCell(pipe, "Open", "#" + openSeq, (openSeq - lcl >= 0 ? "+" : "") + (openSeq - lcl));
    pipeCell(pipe, "Acquiring", String(acquiring), "ledgers");
    pipeCell(pipe, "Sync pending", String(pending), "closed");
    pipeCell(pipe, "Round", (cons.round_duration_ms || 0) + " ms", cons.phase || "—");

    const now = Date.now();
    const fresh = snap !== lastRateSnap;
    const dt = fresh && prevPollAt ? Math.max(0.001, (now - prevPollAt) / 1000) : 0;
    const rx = (ov.message_counters && ov.message_counters.rx) || {};
    const tx = (ov.message_counters && ov.message_counters.tx) || {};
    const stages = [
      ["Transactions in", counterOf(rx, "mtTRANSACTION")],
      ["Proposals in", counterOf(rx, "mtPROPOSE_LEDGER")],
      ["Validations in", counterOf(rx, "mtVALIDATION")],
      ["Ledger data in", counterOf(rx, "mtLEDGER_DATA")],
      ["Ledger fetches out", counterOf(tx, "mtGET_LEDGER")],
      ["Sent", ov.message_counters ? (ov.message_counters.tx_total || 0) : 0]
    ];
    const maxCount = stages.reduce(function(m, s){ return Math.max(m, s[1]); }, 0);
    const fall = byId("waterfall");
    clearEl(fall);
    stages.forEach(function(stage){
      let rate = lastRates[stage[0]] || "—";
      if(fresh && prevCounters && dt){
        const before = prevCounters[stage[0]] || 0;
        const perS = (stage[1] - before) / dt;
        rate = (perS >= 0 ? perS.toFixed(1) : "0.0") + "/s";
        lastRates[stage[0]] = rate;
      }
      fallRow(fall, stage[0], stage[1], maxCount, rate);
    });
    const rxTotal = ov.message_counters ? (ov.message_counters.rx_total || 0) : 0;
    let curMsgS = 0;
    let curNodesS = 0;
    const syncObj = ov.sync || {};
    const nodesApplied = syncObj.nodes_applied_total || 0;
    if(prevCounters && dt){
      curMsgS = Math.max(0, (rxTotal - (prevCounters.__rx || 0)) / dt);
      rateSamples.push(curMsgS);
      if(rateSamples.length > 30) rateSamples.shift();
      if(prevNodesApplied !== null){
        curNodesS = Math.max(0, (nodesApplied - prevNodesApplied) / dt);
      }
    }
    if(fresh){
      prevNodesApplied = nodesApplied;
    }
    renderChallengerWaterfall(snap, curMsgS, curNodesS, fresh);
    const spark = byId("msgSpark");
    clearEl(spark);
    const peak = rateSamples.reduce(function(m, n){ return Math.max(m, n); }, 0);
    rateSamples.forEach(function(n){
      const bar = el("i");
      bar.style.height = (peak > 0 ? Math.max(4, Math.round((n / peak) * 100)) : 4) + "%";
      spark.appendChild(bar);
    });
    if(fresh){
      const next = { __rx: rxTotal };
      stages.forEach(function(stage){ next[stage[0]] = stage[1]; });
      prevCounters = next;
      prevPollAt = now;
      lastRateSnap = snap;
    }

    const path = byId("txPath");
    clearEl(path);
    const steps = [
      ["Seen", open.seen_tx_count || 0],
      ["Queued", open.engine_open_tx_count || 0],
      ["Deferred", open.deferred_tx_count || 0],
      ["Held", open.held_tx_count || 0],
      ["Applied", open.candidate_tx_count || 0]
    ];
    const pathMax = steps.reduce(function(m, s){ return Math.max(m, s[1]); }, 0);
    steps.forEach(function(step){
      fallRow(path, step[0], step[1], pathMax, String(step[1]));
    });
    const online = (cons.trusted_validators || []).filter(function(v){ return v.online; }).length;
    renderKv(byId("unlKv"), [
      ["UNL", String(cons.unl_size || 0) + " / quorum " + (cons.unl_quorum || 0), false],
      ["Online", String(online), false],
      ["Offline", String(cons.offline_count || 0), false],
      ["Laggards", String(cons.laggards_count || 0), false],
      ["Store", (snap.nodestore && snap.nodestore.backend) || "—", false],
      ["Cache hit", snap.nodestore ? (((snap.nodestore.cache_hit_ratio || 0) * 100).toFixed(1) + "%") : "—", false]
    ]);
  }

  function renderChallengerWaterfall(snap, curMsgS, curNodesS, fresh){
    const node = snap.node || {};
    const cons = snap.consensus || {};
    const ledg = snap.ledger || {};
    const open = ledg.open || {};
    const ov = snap.overlay || {};
    const sync = ov.sync || {};
    const ns = snap.nodestore || {};
    const rt = snap.runtime || {};
    const rxTotal = ov.message_counters ? (ov.message_counters.rx_total || 0) : 0;
    const rxMap = (ov.message_counters && ov.message_counters.rx) || {};
    const valCount = rxMap.mtVALIDATION || 0;
    const propCount = rxMap.mtPROPOSE_LEDGER || 0;
    const nodesApplied = sync.nodes_applied_total || 0;
    const unusedStale = (sync.nodes_unused_total || 0) + (sync.stale_replies_ignored_total || 0);
    const poolTotal = (open.candidate_tx_count || 0) + (open.deferred_tx_count || 0) + (open.held_tx_count || 0);
    const heldDef = (open.deferred_tx_count || 0) + (open.held_tx_count || 0);
    const wrongTimeouts = (rt.wrong_ledger_switches_total || 0) + (sync.peer_slot_timeouts_total || 0);
    const rssMb = (rt.rss_bytes || 0) / (1024 * 1024);

    if(fresh){
      pushTs();
      pushHist(hist.msgS, curMsgS);
      pushHist(hist.nodesS, curNodesS);
      pushHist(hist.closeMs, rt.last_close_ledger_ms || 0);
      pushHist(hist.persistMs, rt.last_store_persist_ms || 0);
      pushHist(hist.bonnMs, ns.bonneville_last_apply_ms || 0);
      pushHist(hist.stallMs, rt.event_loop_max_stall_ms || 0);
      pushHist(hist.rssMb, rssMb);
      pushHist(hist.txPool, poolTotal);
      pushHist(hist.roundMs, cons.prev_round_ms || 0);
    }

    // Recent ledger strip (Firedancer slot strip style)
    const strip = byId("wfLedgerStrip");
    if(strip){
      clearEl(strip);
      const recent = (ledg.history || []).slice(0, 12).reverse();
      recent.forEach(function(h){
        strip.appendChild(el("span", "wf-pill" + (h.validated ? " is-val" : ""), "#" + h.ledger_seq));
      });
      const openSeq = open.seq || ((ledg.lcl ? ledg.lcl.ledger_seq : 0) + 1);
      strip.appendChild(el("span", "wf-pill is-next", "next #" + openSeq));
    }

    const sumBadge = byId("wfSummaryBadge");
    if(sumBadge){
      sumBadge.textContent = (node.server_state || "syncing") + " | " + curMsgS.toFixed(0) + " msg/s | " + fmtNum(curNodesS) + " nodes/s | lag " + (rt.validated_tip_lag_ledgers || 0);
    }

    // Update SVG waterfall labels
    const ingressTotal = Math.max(1, rxTotal + poolTotal);
    byId("wfValTls").textContent = fmtWf(rxTotal, ingressTotal) + " (" + (ov.tls_peer_count || 0) + " TLS)";
    byId("wfValPool").textContent = fmtWf(poolTotal, ingressTotal);
    byId("wfValIngress").textContent = fmtNum(rxTotal + poolTotal);
    byId("wfValLoop").textContent = "stall " + (rt.event_loop_max_stall_ms || 0) + "ms";
    byId("wfValUnused").textContent = fmtWf(unusedStale, Math.max(1, nodesApplied + unusedStale));
    byId("wfValSync").textContent = fmtNum(nodesApplied) + " nodes";
    byId("wfValHeld").textContent = fmtWf(heldDef, Math.max(1, poolTotal));
    byId("wfValRcpa").textContent = fmtNum(valCount + propCount) + " msgs";
    byId("wfValWrong").textContent = String(rt.wrong_ledger_switches_total || 0) + " / " + String(sync.peer_slot_timeouts_total || 0);
    byId("wfValClose").textContent = (rt.last_close_ledger_ms || 0) + "ms";
    byId("wfValStore").textContent = (rt.last_store_persist_ms || 0) + "ms (" + fmtNum(ns.object_count || 0) + ")";
    byId("wfValBonn").textContent = (ns.bonneville_last_apply_ms || 0) + "ms (#" + (ns.bonneville_latest_seq || 0) + ")";
    const relEl = byId("wfValReloads");
    const reloads = ns.load_ledger_from_disk_total || 0;
    relEl.textContent = String(reloads);
    relEl.setAttribute("class", "wf-node-val " + (reloads === 0 ? "wf-node-val--ok" : "wf-node-val--bad"));

    // Dynamic ribbon widths & particle animation speeds
    const activeFlow = curMsgS > 0.5 || curNodesS > 1;
    ["wfAnimTls", "wfAnimLoop", "wfAnimSync", "wfAnimClose", "wfAnimStore", "wfAnimBonn"].forEach(function(id){
      const p = byId(id);
      if(!p) return;
      if(!activeFlow){
        p.setAttribute("class", "wf-flow wf-flow--idle");
      } else if(curNodesS > 1000 || curMsgS > 40){
        p.setAttribute("class", "wf-flow wf-flow--fast");
      } else {
        p.setAttribute("class", "wf-flow");
      }
    });
    byId("wfPathUnused").setAttribute("stroke-width", unusedStale > 0 ? "3" : "1.5");
    byId("wfPathHeld").setAttribute("stroke-width", heldDef > 0 ? "3" : "1.5");
    byId("wfPathWrong").setAttribute("stroke-width", wrongTimeouts > 0 ? "3" : "1.5");

    // 9 Firedancer-style bottom stage sparkline tiles
    const tilesEl = byId("wfTiles");
    if(tilesEl){
      const tileSpecs = [
        { name: "net (in)", meta: (ov.tls_peer_count || 0) + " TLS", val: curMsgS.toFixed(1) + "/s", color: "#7AA8FF", data: hist.msgS, tip: "Inbound P2P overlay frames per second across all active mutual-TLS peers." },
        { name: "sync", meta: "slots " + (sync.peer_slots_sent || 0), val: fmtNum(curNodesS) + "/s", color: "#21E46B", data: hist.nodesS, tip: "SHAMap state & tx nodes fetched and verified per second by the 6-shard coordinator (1 in-flight slot per peer)." },
        { name: "consensus", meta: cons.phase || "—", val: (cons.prev_round_ms || 0) + "ms", color: "#A98BFF", data: hist.roundMs, tip: "RCPA consensus phase and duration of the previous closed consensus round in milliseconds." },
        { name: "tx pool", meta: "held " + (open.held_tx_count || 0), val: String(open.candidate_tx_count || 0) + " tx", color: "#E1DB26", data: hist.txPool, tip: "Candidate transactions applied to the open ledger plus held/deferred retry transactions waiting for next close." },
        { name: "close", meta: "RAM CoW", val: (rt.last_close_ledger_ms || 0) + "ms", color: "#21E46B", data: hist.closeMs, tip: "Wall-clock time to execute transactions and seal immutable Copy-on-Write SHAMaps in RAM (disk writes are offloaded)." },
        { name: "writer", meta: "off-loop", val: (rt.last_store_persist_ms || 0) + "ms", color: "#7AA8FF", data: hist.persistMs, tip: "Background ledger-writer OS thread time to persist ledger headers and tx_map to TxLog." },
        { name: "bonneville", meta: "#" + (ns.bonneville_latest_seq || 0), val: (ns.bonneville_last_apply_ms || 0) + "ms", color: "#70EE97", data: hist.bonnMs, tip: "Bonneville FlatState incremental diff-apply time and latest committed ledger sequence." },
        { name: "tail", meta: "rel " + reloads, val: (rt.event_loop_max_stall_ms || 0) + "ms", color: "#FF7A52", data: hist.stallMs, tip: "Worst-case main event-loop handler stall (ms) and cumulative full-ledger disk reloads (target: 0)." },
        { name: "memory", meta: "snaps " + (ns.in_memory_snapshots || 0), val: rssMb.toFixed(0) + " MB", color: "#E1DB26", data: hist.rssMb, tip: "Process Resident Set Size (RSS) in MB and number of CoW-shared ledger snapshots held in RAM (cap: 8)." }
      ];
      // Mount the 9 sparkline tiles + canvases ONCE; update textContent & redraw in-place.
      tileSpecs.forEach(function(spec){
        let rec = tileDom[spec.name];
        if(!rec){
          const tile = el("div", "wf-tile");
          tile.setAttribute("data-tip", spec.tip);
          const top = el("div", "wf-tile__top");
          top.appendChild(el("span", "wf-tile__name", spec.name));
          const metaEl = el("span", "wf-tile__meta", spec.meta);
          top.appendChild(metaEl);
          tile.appendChild(top);
          const valEl = el("div", "wf-tile__val", spec.val);
          valEl.style.color = spec.color;
          tile.appendChild(valEl);
          const cv = document.createElement("canvas");
          tile.appendChild(cv);
          tilesEl.appendChild(tile);
          rec = tileDom[spec.name] = { tile: tile, metaEl: metaEl, valEl: valEl, cv: cv };
        }
        rec.tile.setAttribute("data-tip-title", spec.name + " · " + spec.meta);
        rec.metaEl.textContent = spec.meta;
        rec.valEl.textContent = spec.val;
        drawSeriesCanvas(rec.cv, [{ data: spec.data, color: spec.color, fill: "rgba(33,228,107,0.14)", width: 1.5 }], true);
      });
    }

    // 3 Real-Time Rolling Performance Charts
    byId("chLegMsg").textContent = curMsgS.toFixed(1) + " msg/s";
    byId("chLegNodes").textContent = fmtNum(curNodesS) + " nodes/s";
    drawSeriesCanvas(byId("chartThroughput"), [
      { label: "msg/s", unit: "/s", data: hist.msgS, color: "#7AA8FF", fill: "rgba(122,168,255,0.28)", width: 2 },
      { label: "nodes/s", unit: "/s", data: hist.nodesS, color: "#21E46B", width: 2 }
    ], true, { interactive: true });

    byId("chLegClose").textContent = "close " + (rt.last_close_ledger_ms || 0) + "ms";
    byId("chLegPersist").textContent = "write " + (rt.last_store_persist_ms || 0) + "ms";
    byId("chLegBonn").textContent = "bonn " + (ns.bonneville_last_apply_ms || 0) + "ms";
    drawSeriesCanvas(byId("chartLatency"), [
      { label: "close", unit: "ms", sharedScale: true, data: hist.closeMs, color: "#21E46B", fill: "rgba(33,228,107,0.22)", width: 2 },
      { label: "write", unit: "ms", sharedScale: true, data: hist.persistMs, color: "#7AA8FF", width: 1.8 },
      { label: "bonn", unit: "ms", sharedScale: true, data: hist.bonnMs, color: "#A98BFF", width: 1.8 }
    ], true, { interactive: true });

    byId("chLegStall").textContent = "stall " + (rt.event_loop_max_stall_ms || 0) + "ms";
    byId("chLegRss").textContent = rssMb.toFixed(0) + " MB";
    drawSeriesCanvas(byId("chartTailMem"), [
      { label: "stall", unit: "ms", data: hist.stallMs, color: "#FF7A52", fill: "rgba(255,122,82,0.22)", width: 2 },
      { label: "RSS", unit: "MB", data: hist.rssMb, color: "#E1DB26", width: 1.8 }
    ], true, { interactive: true });
  }

  async function pollTelemetry(){
    if(pollInFlight || document.hidden) return;
    pollInFlight = true;
    const pill = byId("livePill");
    const txt = byId("liveText");
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const abortId = ctrl ? setTimeout(function(){ ctrl.abort(); }, 4000) : null;
    try{
      const opts = { cache: "no-store" };
      if(ctrl) opts.signal = ctrl.signal;
      const resp = await fetch("/api/telemetry", opts);
      if(!resp.ok) throw new Error("HTTP " + resp.status);
      const snap = await resp.json();
      pill.className = "livepill" + (pollMs === 0 ? " is-paused" : "");
      txt.textContent = pollMs === 0 ? "Paused" : ("Live " + (pollMs / 1000) + "s");
      renderTelemetry(snap);
    } catch(err){
      pill.className = "livepill is-err";
      txt.textContent = err && err.name === "AbortError" ? "Timeout (4s)" : ("Error: " + err.message);
    } finally {
      if(abortId) clearTimeout(abortId);
      pollInFlight = false;
    }
  }
  function closeSse(){
    if(sseSource){
      try{ sseSource.close(); } catch(_){}
      sseSource = null;
    }
  }
  let pendingSnap = null;
  let renderRafId = 0;
  function scheduleRender(snap){
    pendingSnap = snap;
    if(document.hidden || renderRafId) return;
    renderRafId = requestAnimationFrame(function(){
      renderRafId = 0;
      const s = pendingSnap;
      pendingSnap = null;
      if(s) renderTelemetry(s);
    });
  }

  function connectSse(){
    closeSse();
    const pill = byId("livePill");
    const txt = byId("liveText");
    if(typeof EventSource === "undefined"){
      setPollInterval(1000);
      return;
    }
    pill.className = "livepill";
    txt.textContent = "Connecting SSE…";
    const es = new EventSource("/api/events");
    sseSource = es;
    es.onopen = function(){
      if(sseSource !== es) return;
      pill.className = "livepill";
      txt.textContent = "Live · SSE";
    };
    es.onmessage = function(ev){
      if(sseSource !== es || !ev || !ev.data) return;
      try{
        const snap = JSON.parse(ev.data);
        pill.className = "livepill";
        txt.textContent = "Live · SSE";
        scheduleRender(snap);
      } catch(_){}
    };
    es.onerror = function(){
      if(sseSource !== es) return;
      pill.className = "livepill is-err";
      txt.textContent = "SSE reconnecting…";
    };
  }
  document.addEventListener("visibilitychange", function(){
    if(!document.hidden){
      if(pendingSnap) scheduleRender(pendingSnap);
      if(pollMs === -1 && (!sseSource || sseSource.readyState === 2)){
        connectSse();
      } else if(pollMs > 0){
        pollTelemetry();
      }
    }
  });

  function setPollInterval(ms){
    pollMs = ms;
    if(timerId){ clearInterval(timerId); timerId = null; }
    closeSse();
    document.querySelectorAll("[data-poll]").forEach(function(btn){
      btn.setAttribute("aria-pressed", Number(btn.getAttribute("data-poll")) === ms ? "true" : "false");
    });
    if(ms === -1){
      connectSse();
    } else if(ms > 0){
      timerId = setInterval(pollTelemetry, ms);
      byId("livePill").className = "livepill";
      byId("liveText").textContent = "Live " + (ms / 1000) + "s";
      pollTelemetry();
    } else {
      byId("livePill").className = "livepill is-paused";
      byId("liveText").textContent = "Paused";
    }
  }

  async function runRpc(ev){
    if(ev) ev.preventDefault();
    const method = byId("rpcMethod").value;
    const rawParams = byId("rpcParams").value.trim() || "{}";
    const statusEl = byId("rpcStatus");
    const outEl = byId("rpcOutput");
    let paramsObj;
    try{
      paramsObj = JSON.parse(rawParams);
    } catch(e){
      statusEl.textContent = "invalid params JSON";
      outEl.textContent = String(e);
      return;
    }
    statusEl.textContent = "sending...";
    try{
      const resp = await fetch("/", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: method, params: [paramsObj] })
      });
      const data = await resp.json();
      statusEl.textContent = "HTTP " + resp.status;
      outEl.textContent = JSON.stringify(data, null, 2);
    } catch(err){
      statusEl.textContent = "network error";
      outEl.textContent = String(err);
    }
  }

  document.querySelectorAll("[data-poll]").forEach(function(btn){
    btn.addEventListener("click", function(){ setPollInterval(Number(btn.getAttribute("data-poll"))); });
  });
  document.querySelectorAll("[data-win]").forEach(function(btn){
    btn.addEventListener("click", function(){
      const w = Number(btn.getAttribute("data-win")) || 60;
      chartWindow = w;
      document.querySelectorAll("[data-win]").forEach(function(b){
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      Object.keys(chartState).forEach(function(id){
        const cv = byId(id);
        const st = chartState[id];
        if(cv && st) drawSeriesCanvas(cv, st.seriesList, st.fillFirst, st.opts);
      });
    });
  });
  document.querySelectorAll("[data-wf-unit]").forEach(function(btn){
    btn.addEventListener("click", function(){
      wfUnit = btn.getAttribute("data-wf-unit") || "count";
      document.querySelectorAll("[data-wf-unit]").forEach(function(b){
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      if(lastSnap) renderTelemetry(lastSnap);
    });
  });
  byId("refreshBtn").addEventListener("click", pollTelemetry);
  (function initNavToggle(){
    const btn = byId("menuBtn");
    try{
      if(window.innerWidth > 960 && localStorage.getItem("challenger.navCollapsed") === "1"){
        document.body.classList.add("nav-collapsed");
        btn.setAttribute("aria-expanded", "false");
      }
    } catch(_){}
    btn.addEventListener("click", function(){
      if(window.innerWidth <= 960){
        const open = document.body.classList.toggle("nav-open");
        btn.setAttribute("aria-expanded", open ? "true" : "false");
      } else {
        const collapsed = document.body.classList.toggle("nav-collapsed");
        btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        try{ localStorage.setItem("challenger.navCollapsed", collapsed ? "1" : "0"); } catch(_){}
      }
    });
    document.addEventListener("click", function(ev){
      if(window.innerWidth <= 960 && document.body.classList.contains("nav-open")){
        const side = document.querySelector(".side");
        if(side && !side.contains(ev.target) && !btn.contains(ev.target)){
          document.body.classList.remove("nav-open");
          btn.setAttribute("aria-expanded", "false");
        }
      }
    });
  })();
  let filterTimer = 0;
  byId("globalFilter").addEventListener("input", function(){
    if(filterTimer) clearTimeout(filterTimer);
    filterTimer = setTimeout(function(){
      filterTimer = 0;
      if(lastSnap) scheduleRender(lastSnap);
    }, 120);
  });
  document.querySelectorAll("#amendFilterBar [data-am]").forEach(function(btn){
    btn.addEventListener("click", function(){
      amendMode = btn.getAttribute("data-am");
      document.querySelectorAll("#amendFilterBar [data-am]").forEach(function(b){
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      if(lastSnap) renderTelemetry(lastSnap);
    });
  });
  document.querySelectorAll("#rpcPresets [data-method]").forEach(function(btn){
    btn.addEventListener("click", function(){
      byId("rpcMethod").value = btn.getAttribute("data-method");
      byId("rpcParams").value = btn.getAttribute("data-params");
      runRpc();
    });
  });
  document.querySelectorAll("#sideNav a[href^='#']").forEach(function(a){
    a.addEventListener("click", function(){
      document.querySelectorAll("#sideNav a").forEach(function(n){ n.removeAttribute("aria-current"); });
      a.setAttribute("aria-current", "page");
      document.body.classList.remove("nav-open");
    });
  });
  byId("rpcForm").addEventListener("submit", runRpc);

  // Floating hover/focus info tooltip engine (zero-dependency, works on HTML & SVG)
  const tipPop = el("div", "tip-pop");
  tipPop.setAttribute("role", "tooltip");
  const tipTitle = el("div", "tip-pop__t");
  const tipBody = el("div", "tip-pop__b");
  tipPop.appendChild(tipTitle);
  tipPop.appendChild(tipBody);
  document.body.appendChild(tipPop);

  let activeTipTarget = null;
  let tipW = 260;
  let tipH = 64;
  function positionTip(x, y){
    const pad = 14;
    let left = x + pad;
    let top = y + pad;
    if(left + tipW > window.innerWidth - 10){
      left = Math.max(10, x - tipW - pad);
    }
    if(top + tipH > window.innerHeight - 10){
      top = Math.max(10, y - tipH - pad);
    }
    tipPop.style.transform = "translate3d(" + left + "px," + top + "px,0)";
  }
  function showTip(target, x, y){
    const text = target.getAttribute("data-tip");
    if(!text) return;
    const title = target.getAttribute("data-tip-title") || "";
    tipTitle.textContent = title;
    tipTitle.style.display = title ? "block" : "none";
    tipBody.textContent = text;
    tipPop.classList.add("is-vis");
    const rect = tipPop.getBoundingClientRect();
    tipW = rect.width || 260;
    tipH = rect.height || 64;
    positionTip(x, y);
  }
  function hideTip(){
    activeTipTarget = null;
    tipPop.classList.remove("is-vis");
  }
  document.addEventListener("mouseover", function(ev){
    const t = ev.target && ev.target.closest ? ev.target.closest("[data-tip]") : null;
    if(t){
      activeTipTarget = t;
      showTip(t, ev.clientX, ev.clientY);
    } else if(activeTipTarget){
      hideTip();
    }
  });
  document.addEventListener("mousemove", function(ev){
    if(activeTipTarget){
      positionTip(ev.clientX, ev.clientY);
    }
  });
  document.addEventListener("mouseout", function(ev){
    if(!activeTipTarget) return;
    const rel = ev.relatedTarget && ev.relatedTarget.closest ? ev.relatedTarget.closest("[data-tip]") : null;
    if(!rel) hideTip();
  });

  pollTelemetry();
  setPollInterval(-1);
})();
</script>
</body>
</html>
"##;
