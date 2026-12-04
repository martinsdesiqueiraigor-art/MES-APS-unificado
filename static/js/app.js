/* Casillas MES — comportamento comum a todas as telas. */
(function () {
  var html = document.documentElement;

  window.alternarTema = function () {
    var novo = html.getAttribute('data-tema') === 'escuro' ? 'claro' : 'escuro';
    html.setAttribute('data-tema', novo);
    try { localStorage.setItem('mes-tema', novo); } catch (e) {}
  };
  window.abrirMenu = function () { document.body.classList.add('menu-aberto'); };
  window.fecharMenu = function () { document.body.classList.remove('menu-aberto'); };
  window.alternarUsuario = function (ev) {
    if (ev) ev.stopPropagation();
    var box = document.getElementById('usuarioBox');
    if (box) box.classList.toggle('aberto');
  };
  document.addEventListener('click', function (e) {
    var box = document.getElementById('usuarioBox');
    if (box && box.classList.contains('aberto') && !e.target.closest('#usuarioBox')) box.classList.remove('aberto');
  });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') window.fecharMenu(); });

  // Cronômetro visível dos apontamentos ativos
  window.updateChronos = function () {
    document.querySelectorAll('.crono').forEach(function (el) {
      var s = el.dataset.start;
      if (!s) return;
      var t0 = new Date(s.replace(' ', 'T') + 'Z').getTime();
      if (isNaN(t0)) return;
      var diff = Math.max(0, Math.floor((Date.now() - t0) / 1000));
      var h = String(Math.floor(diff / 3600)).padStart(2, '0');
      var m = String(Math.floor((diff % 3600) / 60)).padStart(2, '0');
      var sec = String(diff % 60).padStart(2, '0');
      el.textContent = h + ':' + m + ':' + sec;
    });
  };

  // Pendências (fila) e Andon — consulta a cada 15 s; supervisor ouve um aviso sonoro
  var lastPend = null, lastAndon = null;
  function isSup() { return document.body.dataset.sup === '1'; }
  function beep() {
    try {
      var ctx = new (window.AudioContext || window.webkitAudioContext)();
      var o = ctx.createOscillator(), g = ctx.createGain();
      o.connect(g); g.connect(ctx.destination);
      o.type = 'sine'; o.frequency.value = 880;
      g.gain.setValueAtTime(0.15, ctx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.6);
      o.start(); o.stop(ctx.currentTime + 0.6);
    } catch (e) {}
  }
  function esc(t) { var d = document.createElement('div'); d.textContent = t == null ? '' : String(t); return d.innerHTML; }
  function renderAndon(lista) {
    var el = document.getElementById('andon-banner');
    if (!el) return;
    if (!lista || !lista.length) { el.style.display = 'none'; el.innerHTML = ''; return; }
    el.innerHTML = '<b>ANDON — ' + lista.length + ' máquina(s) parada(s)</b>' + lista.map(function (p) {
      return '<div data-testid="andon-item-' + esc(p.id) + '" style="margin-top:4px;"><b>' + esc(p.maquina || 'Máquina não informada') +
        '</b> · ' + esc(p.motivo) + ' · ' + esc(p.operador) + ' · <b>' + esc(p.minutos) + ' min</b></div>';
    }).join('');
    el.style.display = 'block';
    var ids = lista.map(function (p) { return p.id; });
    if (lastAndon !== null && ids.some(function (i) { return lastAndon.indexOf(i) < 0; })) { beep(); setTimeout(beep, 700); }
    lastAndon = ids;
  }
  window.updateBadgeFila = function () {
    fetch('/pendencias/count').then(function (r) { return r.json(); }).then(function (j) {
      document.querySelectorAll('[data-contador-fila]').forEach(function (b) {
        if (j.count > 0) { b.textContent = j.count; b.style.display = 'inline-flex'; } else { b.style.display = 'none'; }
      });
      if (isSup() && lastPend !== null && j.count > lastPend) beep();
      lastPend = j.count;
      if (isSup()) renderAndon(j.andon);
    }).catch(function () {});
  };

  window.updateBadgeEstoque = function () {
    fetch('/estoque/alertas/count').then(function (r) { return r.json(); }).then(function (j) {
      document.querySelectorAll('[data-contador-estoque]').forEach(function (b) {
        if (j.alertas > 0) { b.textContent = j.alertas; b.style.display = 'inline-flex'; } else { b.style.display = 'none'; }
      });
    }).catch(function () {});
  };
  document.addEventListener('DOMContentLoaded', function () {
    if (document.body.dataset.logado === '1') { window.updateBadgeEstoque(); setInterval(window.updateBadgeEstoque, 30000); }
    window.updateChronos(); setInterval(window.updateChronos, 1000);
    if (document.body.dataset.logado === '1') { window.updateBadgeFila(); setInterval(window.updateBadgeFila, 15000); }
  });
})();

/* Modais das telas de gestão (antes embutidos em MODAL_CSS) */
function openM(id) { document.getElementById(id).classList.add('on'); }
function closeM(id) { document.getElementById(id).classList.remove('on'); }
function fillEdit(id, data) {
  for (var k in data) { var el = document.querySelector('#' + id + ' [name="' + k + '"]'); if (el) el.value = data[k] || ''; }
  openM(id);
}
