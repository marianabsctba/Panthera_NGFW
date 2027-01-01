/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Telas do Panthera NGFW. Todo texto vindo da rede passa por esc(): nome de dispositivo, de
 * arquivo e de site podem ser escritos por quem ataca.
 */
$(function () {
    'use strict';
    const raiz = $('#panthera');
    const API = '/api/panthera/central/';

    const esc = (t) => String(t ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const num = (n) => Number(n || 0).toLocaleString('pt-BR');
    const bytes = (n) => {
        n = Number(n || 0);
        let i = 0;
        while (n >= 1000 && i < 4) { n /= 1000; i++; }
        return n.toLocaleString('pt-BR', { maximumFractionDigits: i ? 1 : 0 }) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][i];
    };
    const data = (s) => s ? new Date(s * 1000).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
    const hora = (s) => new Date(s * 1000).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
    const ha = (s) => {
        const m = Math.max(0, Math.round((Date.now() / 1000 - s) / 60));
        if (m < 1) { return 'agora'; }
        if (m < 60) { return `há ${m} min`; }
        return m < 2880 ? `há ${Math.round(m / 60)} h` : `há ${Math.round(m / 1440)} dias`;
    };
    const plural = (n, um, varios) => `${num(n)} ${Number(n) === 1 ? um : varios}`;
    const nivel = (r) => r >= 80 ? 'critico' : r >= 50 ? 'alto' : r >= 20 ? 'medio' : 'baixo';
    const NIVEL = { critico: 'Crítico', alto: 'Alto', medio: 'Médio', baixo: 'Baixo' };
    const risco = (r) => `<span class="pn-risco pn-${nivel(r)}" title="Risco ${r} de 100"><b>${num(r)}</b> ${NIVEL[nivel(r)]}</span>`;
    const quem = (d) => `<b>${esc(d.nome || d.ip)}</b>${d.nome ? ` <span class="pn-fraco">${esc(d.ip)}</span>` : ''}${d.usuario ? ` <span class="pn-fraco">${esc(d.usuario)}</span>` : ''}`;
    const vazio = (t) => `<p class="pn-vazio">${esc(t)}</p>`;
    const painel = (titulo, corpo, lado = '') => `<section class="content-box pn-painel"><header><h2>${esc(titulo)}</h2>${lado}</header>${corpo}</section>`;

    const ler = (caminho, dados) => $.ajax({ url: API + caminho, data: dados, dataType: 'json', cache: false });
    const mandar = (caminho, dados) => $.ajax({ url: API + caminho, type: 'POST', data: dados || {}, dataType: 'json' });
    const avisar = (titulo, texto, tipo) => BootstrapDialog.show({
        type: tipo || BootstrapDialog.TYPE_WARNING, title: esc(titulo), message: esc(texto),
        buttons: [{ label: 'Fechar', action: (d) => d.close() }]
    });
    const pedir = (titulo, html, botao, aoConfirmar) => BootstrapDialog.show({
        type: BootstrapDialog.TYPE_PRIMARY, title: esc(titulo), message: html,
        buttons: [{ label: 'Cancelar', action: (d) => d.close() },
            { label: botao, cssClass: 'btn-primary', action: (d) => { aoConfirmar(d); d.close(); } }]
    });
    const conferir = (r, depois) => { if (r.ok) { depois(); } else { avisar('Não foi possível concluir', r.mensagem); } };
    const falhou = () => raiz.html(vazio('O motor não respondeu. Abra Registro para ver o motivo.'));

    function tabela(colunas, linhas, aoAbrir, textoVazio) {
        if (!linhas.length) { return $(vazio(textoVazio)); }
        const caixa = $('<div class="pn-rolagem"><table class="table table-condensed table-hover pn-tabela"><thead><tr></tr></thead><tbody></tbody></table></div>');
        colunas.forEach((c) => caixa.find('thead tr').append($('<th>').text(c.t).toggleClass('pn-num', !!c.n)));
        const corpo = caixa.find('tbody');
        linhas.forEach((l) => {
            const tr = $('<tr>').html(colunas.map((c) => `<td class="${c.n ? 'pn-num' : ''}">${c.f(l)}</td>`).join(''));
            if (aoAbrir) {
                tr.addClass('pn-abre').attr('tabindex', 0).on('click keydown', (e) => {
                    if (e.type === 'keydown' && e.key !== 'Enter') { return; }
                    if (!$(e.target).closest('button,a').length) { aoAbrir(l); }
                });
            }
            corpo.append(tr);
        });
        return caixa;
    }

    function filtravel(alvo, colunas, linhas, texto, aoAbrir, textoVazio, dominios = []) {
        const dominio = $('<select class="form-control pn-busca" aria-label="Domínio virtual"><option value="">Todos os domínios</option></select>');
        dominios.forEach((d) => dominio.append($('<option>').val(d).text(d)));
        if (dominios.length) {
            colunas = colunas.concat({ t: 'Domínio', f: (l) => esc(l.dominio) });
            alvo.append(dominio);
        }
        const busca = $('<input type="search" class="form-control pn-busca" placeholder="Procurar" aria-label="Procurar">');
        const lugar = $('<div>');
        const mostrar = () => {
            const termo = busca.val().toLowerCase();
            const achados = linhas.filter((l) => !dominio.val() || l.dominio === dominio.val()).filter((l) => !termo || texto(l).toLowerCase().includes(termo));
            lugar.empty().append(tabela(colunas, achados.slice(0, 300), aoAbrir, termo ? 'Nada encontrado.' : textoVazio));
            if (achados.length > 300) { lugar.append(`<p class="pn-fraco">Mostrando 300 de ${num(achados.length)}. Use a busca para achar os outros.</p>`); }
        };
        busca.on('input', mostrar);
        dominio.on('change', mostrar);
        if (linhas.length > 8) { alvo.append(busca); }
        alvo.append(lugar);
        mostrar();
    }

    function agir(tipo, ip, motivo, depois) {
        const isolar = tipo === 'quarentena';
        pedir(isolar ? `Isolar ${ip}` : `Bloquear ${ip}`,
            `<p>${isolar ? 'O dispositivo perde a internet e o acesso às outras redes. Dentro do mesmo segmento ele ainda fala com os vizinhos.' : 'Ninguém da rede vai conseguir falar com esse endereço.'}</p>
             <label for="pn-prazo">Por quanto tempo</label>
             <select id="pn-prazo" class="form-control"><option value="60">1 hora</option><option value="1440">1 dia</option><option value="10080">7 dias</option><option value="0">Até eu desfazer</option></select>`,
            isolar ? 'Isolar' : 'Bloquear',
            (d) => mandar('agir', { tipo: tipo, alvo: ip, motivo: motivo, minutos: d.getModalBody().find('#pn-prazo').val() }).done((r) => conferir(r, depois)));
    }

    // Central

    function barras(serie) {
        const maior = Math.max(1, ...serie.map((h) => h.enviados + h.recebidos));
        const L = 24, A = 120;
        const colunas = serie.map((h, i) => {
            const r = h.recebidos / maior * A, e = h.enviados / maior * A;
            return `<g><title>${hora(h.hora)}: recebeu ${bytes(h.recebidos)}, enviou ${bytes(h.enviados)}</title>
                <rect x="${i * L}" y="0" width="${L}" height="${A}" fill="transparent"/>
                <rect x="${i * L + 3}" y="${A - r}" width="${L - 6}" height="${r}" fill="url(#pn-metal)"/>
                <rect x="${i * L + 3}" y="${A - r - e}" width="${L - 6}" height="${Math.max(0, e - (r ? 1.5 : 0))}" fill="#c6c6cb"/></g>`;
        }).join('');
        const marcas = serie.map((h, i) => i % 6 === 0 ? `<text x="${i * L + 3}" y="${A + 16}">${hora(h.hora)}</text>` : '').join('');
        return `<svg class="pn-barras" viewBox="0 0 ${serie.length * L} ${A + 20}" role="img" aria-label="Tráfego por hora nas últimas 24 horas">
            <defs><linearGradient id="pn-metal" x1="0" x2="1"><stop offset="0" stop-color="#7d1257"/><stop offset=".38" stop-color="#ffc4e8"/><stop offset=".62" stop-color="#ff5fbd"/><stop offset="1" stop-color="#8a1560"/></linearGradient></defs>
            ${colunas}<line x1="0" x2="${serie.length * L}" y1="${A}" y2="${A}" class="pn-eixo"/>${marcas}</svg>
            <p class="pn-legenda"><span><i class="pn-cor-rosa"></i>Recebido</span><span><i class="pn-cor-cinza"></i>Enviado</span></p>`;
    }

    function ranking(itens, nome, valor, rotulo) {
        const maior = Math.max(1, ...itens.map(valor));
        return itens.map((i) => `<div class="pn-linha"><span class="pn-rotulo">${nome(i)}</span><span class="pn-num">${rotulo(i)}</span>
            <span class="pn-trilho"><span style="width:${valor(i) / maior * 100}%"></span></span></div>`).join('');
    }

    function ativar() {
        $.getJSON('/api/panthera/ajustes/interfaces').done((r) => {
            const lista = r.interfaces.map((i) => `<label class="pn-opcao"><input type="checkbox" value="${esc(i.id)}" ${i.sugerida ? 'checked' : ''}> ${esc(i.nome)} <span class="pn-fraco">${esc(i.placa)}</span></label>`).join('');
            pedir('Ativar proteção', `
                <p>Liga a inspeção de tráfego, o NDR, as iscas, o antimalware, a busca por dados pessoais e as listas de ameaças.</p>
                <fieldset class="pn-campo"><legend>Redes que o Panthera vai vigiar</legend>${lista}</fieldset>
                <fieldset class="pn-campo"><legend>Como tratar as ameaças</legend>
                    <label class="pn-opcao"><input type="radio" name="pn-modo" value="observar" checked> Observar <span class="pn-fraco">só avisa; não há risco de cortar algo legítimo</span></label>
                    <label class="pn-opcao"><input type="radio" name="pn-modo" value="bloquear"> Bloquear <span class="pn-fraco">usa netmap; a rede pisca por alguns segundos e a placa precisa ser compatível</span></label>
                </fieldset>`, 'Ativar', (d) => {
                const corpo = d.getModalBody();
                const escolhidas = corpo.find('input[type=checkbox]:checked').map((_, e) => e.value).get().join(',');
                raiz.html('<p class="pn-vazio"><i class="fa fa-spinner fa-pulse"></i> Ativando. Leva cerca de um minuto.</p>');
                $.post('/api/panthera/ajustes/ativar', { interfaces: escolhidas, modo: corpo.find('input[type=radio]:checked').val() })
                    .done(() => $.post('/api/panthera/servico/reconfigure').always(() => setTimeout(paginas.index, 4000)))
                    .fail(paginas.index);
            });
        });
    }

    const paginas = {};

    paginas.index = function () {
        ler('resumo').done((r) => {
            if (r.ok === false) { falhou(); return; }
            if (!r.ligado) {
                raiz.html(`<section class="content-box pn-inicio"><h2>O firewall ainda não está vigiando a rede</h2>
                    <p>Um passo liga tudo. Você escolhe as redes e se quer só observar ou já bloquear.</p>
                    <button class="btn btn-primary" id="pn-ativar">Ativar proteção</button></section>`);
                $('#pn-ativar').on('click', ativar);
                return;
            }
            const parado = !r.rodando ? 'O motor do Panthera está parado. Abra Registro para ver o motivo.'
                : !r.suricata ? 'A inspeção de tráfego está parada, então nada novo é detectado. Confira em Detecção de intrusão.' : '';
            const pior = r.incidentes.length ? r.incidentes[0].risco : 0;
            const aprendendo = r.inicio && Date.now() / 1000 - r.inicio < 3 * 86400;
            const arq = r.arquivos, ruins = (arq.malicioso || 0) + (arq.suspeito || 0);
            const examinados = ruins + (arq.limpo || 0);
            raiz.html(`
                ${parado ? `<div class="alert alert-danger" role="alert">${parado}</div>` : ''}
                <section class="content-box pn-estado pn-${nivel(pior)}">
                    <div><h2>${r.abertos ? plural(r.abertos, 'incidente pede atenção', 'incidentes pedem atenção') : 'Nenhuma ameaça ativa'}</h2>
                    <p>${r.conter ? 'Isola sozinho quando o risco é alto.' : 'Em observação: avisa e espera você decidir.'}${r.bloqueia ? '' : ' As regras de bloqueio só avisam, porque o IPS está em modo de observação.'}${aprendendo ? ' Ainda está aprendendo o que é normal nesta rede.' : ''}</p></div>
                    <a class="btn btn-default" href="/ui/panthera/ajustes">Ajustar</a>
                </section>
                <div class="pn-numeros">
                    <a class="content-box" href="/ui/panthera/postura"><span>Nota de segurança</span><b>${num(r.nota)} <small>${esc(r.conceito)}</small></b><em>${plural(r.pendencias, 'item a corrigir', 'itens a corrigir')}</em></a>
                    <a class="content-box" href="/ui/panthera/dispositivos"><span>Dispositivos em 24 h</span><b>${num(r.dispositivos)}</b><em>${r.em_quarentena} em quarentena</em></a>
                    <a class="content-box" href="/ui/panthera/arquivos"><span>Arquivos examinados em 24 h</span><b>${num(examinados)}</b><em>${plural(ruins, 'perigoso', 'perigosos')}</em></a>
                    <a class="content-box" href="/ui/panthera/ajustes#inteligencia"><span>Ameaças conhecidas</span><b>${num(r.indicadores)}</b><em>nas listas</em></a>
                </div>
                <div class="pn-duas">
                    <div id="pn-incidentes"></div>
                    ${painel('Tráfego em 24 horas', r.trafego.some((h) => h.conexoes) ? barras(r.trafego) : vazio('Ainda não há tráfego registrado.'))}
                    ${painel('Aplicativos mais usados', r.aplicativos.length ? ranking(r.aplicativos, (a) => esc(a.nome), (a) => a.vezes, (a) => plural(a.dispositivos, 'dispositivo', 'dispositivos')) : vazio('Nenhum aplicativo do catálogo foi visto.'), '<a href="/ui/panthera/aplicativos">Ver todos</a>')}
                    ${painel('Quem mais usa a rede', r.maiores.length ? ranking(r.maiores, quem, (a) => a.enviados + a.recebidos, (a) => bytes(a.enviados + a.recebidos)) : vazio('Ainda não há tráfego registrado.'))}
                </div>`);
            const caixa = $(painel('Incidentes', '', '<a href="/ui/panthera/incidentes">Ver todos</a>'));
            caixa.append(tabela([{ t: 'Risco', f: (i) => risco(i.risco) }, { t: 'Dispositivo', f: quem }, { t: 'O que houve', f: (i) => esc(i.titulo) }, { t: 'Último sinal', f: (i) => ha(i.atualizado) }],
                r.incidentes, (i) => { window.location = '/ui/panthera/incidentes#' + i.id; }, 'Nada para investigar agora.'));
            $('#pn-incidentes').append(caixa);
        }).fail(falhou);
    };

    // Incidentes

    function detalhe(d) {
        const nomes = { regularidade: 'Regularidade', intervalo: 'Intervalo (s)', porta: 'Porta', destino: 'Destino', exemplos: 'Exemplos', portas: 'Portas', dispositivos: 'Dispositivos', servicos: 'Serviços', fonte: 'Lista', sha256: 'SHA-256', sid: 'Assinatura', categoria: 'Categoria', bytes: 'Volume', normal: 'Normal', servico: 'Serviço', tipo: 'Tipo', ja4: 'JA4', bloqueado: 'Bloqueado', achados: 'Encontrado', conta: 'Conta', barrado: 'Envio barrado' };
        const valor = (k, v) => {
            if (k === 'bytes' || k === 'normal') { return v === null ? 'sem histórico' : bytes(v); }
            if (k === 'bloqueado' || k === 'barrado') { return v ? 'sim' : 'não'; }
            if (k === 'achados') { return Object.entries(v).map(([t, a]) => `${t.toUpperCase()}: ${a.quantidade}, final ${esc(a.amostra.slice(-2))}`).join('; '); }
            return esc(Array.isArray(v) ? v.join(', ') : v);
        };
        return '<dl class="pn-detalhe">' + Object.entries(d).filter(([, v]) => v !== '' && v !== undefined).map(([k, v]) => `<dt>${esc(nomes[k] || k)}</dt><dd>${valor(k, v)}</dd>`).join('') + '</dl>';
    }

    function abrirIncidente(numero) {
        ler('incidente/' + Number(numero)).done((r) => {
            if (!r.ok) { avisar('Incidente', r.mensagem); lista(); return; }
            const i = r.incidente, voltar = () => abrirIncidente(numero);
            raiz.html(`<p><a href="#" class="pn-voltar"><i class="fa fa-arrow-left"></i> Todos os incidentes</a></p>
                <section class="content-box pn-estado pn-${nivel(i.risco)}"><div><h2>${esc(i.titulo)}</h2><p>${quem(i)} ${i.mac ? `<span class="pn-fraco">${esc(i.mac)}</span>` : ''}</p>
                <p class="pn-fraco">Começou em ${data(i.aberto)}. Último sinal ${ha(i.atualizado)}. Risco máximo: ${num(i.maximo)}.</p></div>${risco(i.risco)}</section>
                <div class="pn-acoes"></div>
                <div class="pn-historia"><div class="pn-etapas"></div>
                ${painel('O que fazer', '<ol class="pn-fazer">' + r.recomendacoes.map((t) => `<li>${esc(t)}</li>`).join('') + '</ol>')}</div>`);
            raiz.find('.pn-voltar').on('click', (e) => { e.preventDefault(); history.replaceState(null, '', location.pathname); lista(); });
            const acoes = raiz.find('.pn-acoes');
            const botao = (t, f, forte) => acoes.append($(`<button class="btn ${forte ? 'btn-primary' : 'btn-default'}">`).text(t).on('click', f));
            if (r.quarentena) { botao('Tirar da quarentena', () => mandar('desfazer/' + r.quarentena.id).done((x) => conferir(x, voltar)), true); }
            else { botao('Isolar dispositivo', () => agir('quarentena', i.ip, 'Incidente ' + i.id, voltar), true); }
            r.destinos.forEach((d) => {
                const nome = d.nome && d.nome !== d.ip ? `${d.ip} (${d.nome})` : d.ip;
                if (d.bloqueio) { botao('Desbloquear ' + nome, () => mandar('desfazer/' + d.bloqueio.id).done((x) => conferir(x, voltar))); }
                else { botao('Bloquear ' + nome, () => agir('bloqueio', d.ip, 'Incidente ' + i.id, voltar)); }
            });
            const mudar = (e) => mandar(`mudar_incidente/${i.id}/${e}`).done((x) => conferir(x, voltar));
            if (i.estado === 'aberto') { botao('Resolvido', () => mudar('resolvido')); botao('Alarme falso', () => mudar('falso')); }
            else { botao('Reabrir', () => mudar('aberto')); }
            const etapas = raiz.find('.pn-etapas');
            r.etapas.forEach((e) => {
                const caixa = $(painel(e.nome, '', `<span class="pn-fraco">${data(e.inicio)}</span>`));
                e.sinais.forEach((s) => {
                    const item = $(`<details class="pn-sinal"><summary><span>${esc(s.titulo)}</span><span class="pn-fraco">${data(s.quando)}${s.vezes > 1 ? `, ${num(s.vezes)} vezes` : ''}</span></summary>
                        <p class="pn-fraco">${esc(s.nome)}${s.tecnica ? `, técnica ${esc(s.tecnica)} do MITRE ATT&amp;CK` : ''}</p>${detalhe(s.detalhe)}</details>`);
                    item.append($('<button class="btn btn-xs btn-default">').text('Não avisar mais sobre isso').on('click', () => {
                        pedir('Parar de avisar', `<p>${esc(s.titulo)}</p><label class="pn-opcao"><input type="radio" name="pn-alcance" value="este" checked> Só para este dispositivo</label>
                            ${s.alvo ? `<label class="pn-opcao"><input type="radio" name="pn-alcance" value="todos"> Para qualquer dispositivo que fale com ${esc(s.alvo)}</label>` : ''}`, 'Parar de avisar',
                        (d) => mandar(`silenciar/${s.id}/${d.getModalBody().find('input:checked').val()}`).done((x) => conferir(x, voltar)));
                    }));
                    caixa.append(item);
                });
                etapas.append(caixa);
            });
            if (!r.etapas.length) { etapas.append(vazio('Todos os sinais deste incidente foram silenciados.')); }
        }).fail(falhou);
    }

    function lista(estado = 'aberto') {
        ler('incidentes/' + estado).done((r) => {
            const nomes = { aberto: 'Abertos', resolvido: 'Resolvidos', falso: 'Alarmes falsos', todos: 'Todos' };
            raiz.html(`<div class="btn-group pn-filtro" role="group">${Object.entries(nomes).map(([k, v]) => `<button class="btn btn-default ${k === estado ? 'active' : ''}" data-estado="${k}">${v}</button>`).join('')}</div>`);
            raiz.find('[data-estado]').on('click', function () { lista($(this).data('estado')); });
            const caixa = $('<section class="content-box pn-painel">').appendTo(raiz);
            filtravel(caixa, [{ t: 'Risco', f: (i) => risco(i.risco) }, { t: 'Dispositivo', f: (i) => quem(i) + (i.quarentena ? ' <span class="pn-selo">Em quarentena</span>' : '') },
                { t: 'O que houve', f: (i) => esc(i.titulo) }, { t: 'Sinais', n: 1, f: (i) => num(i.sinais) }, { t: 'Último sinal', f: (i) => ha(i.atualizado) }],
            r.incidentes || [], (i) => [i.ip, i.nome, i.usuario, i.titulo].join(' '), (i) => { location.hash = i.id; },
            estado === 'aberto' ? 'Nenhum incidente aberto.' : 'Nada aqui ainda.', r.dominios);
        }).fail(falhou);
    }

    paginas.incidentes = () => {
        const n = parseInt(location.hash.slice(1), 10);
        if (n) { abrirIncidente(n); } else { lista(); }
    };
    if (raiz.data('pagina') === 'incidentes') { $(window).on('hashchange', paginas.incidentes); }

    // Dispositivos

    function abrirDispositivo(ip) {
        ler('dispositivo', { ip: ip }).done((r) => {
            if (!r.ok) { avisar('Dispositivo', r.mensagem); return; }
            const d = r.dispositivo;
            raiz.html(`<p><a href="#" class="pn-voltar"><i class="fa fa-arrow-left"></i> Todos os dispositivos</a></p>
                <section class="content-box pn-estado pn-${nivel(d.risco)}"><div><h2>${esc(d.nome || d.ip)}</h2><p>${esc(d.ip)} <span class="pn-fraco">${[d.tipo, d.fabricante, d.mac, d.usuario].filter(Boolean).map(esc).join(', ')}</span></p>
                <p class="pn-fraco">Visto pela primeira vez em ${data(d.primeiro)}. Última atividade ${ha(d.ultimo)}.</p></div>${risco(d.risco)}</section>
                <div class="pn-duas pn-dispositivo"></div>`);
            raiz.find('.pn-voltar').on('click', (e) => { e.preventDefault(); paginas.dispositivos(); });
            const lugar = raiz.find('.pn-dispositivo');
            const por = (titulo, t) => lugar.append($(painel(titulo, '')).append(t));
            por('Com quem fala, em 7 dias', tabela([{ t: 'Destino', f: (c) => esc(c.nome || c.destino) + (c.nome ? ` <span class="pn-fraco">${esc(c.destino)}</span>` : '') }, { t: 'Porta', n: 1, f: (c) => esc(c.porta) },
                { t: 'Enviado', n: 1, f: (c) => bytes(c.enviados) }, { t: 'Recebido', n: 1, f: (c) => bytes(c.recebidos) }], r.destinos, null, 'Sem conversas registradas.'));
            por('Nomes consultados', tabela([{ t: 'Nome', f: (n) => esc(n.nome) }, { t: 'Vezes', n: 1, f: (n) => num(n.vezes) }, { t: 'Última', f: (n) => ha(n.ultima) }], r.nomes, null, 'Nenhum nome registrado.'));
            por('Incidentes', tabela([{ t: 'Risco', f: (i) => risco(i.risco) }, { t: 'O que houve', f: (i) => esc(i.titulo) }, { t: 'Quando', f: (i) => data(i.aberto) }], r.incidentes,
                (i) => { window.location = '/ui/panthera/incidentes#' + i.id; }, 'Nenhum incidente.'));
        }).fail(falhou);
    }

    paginas.dispositivos = () => ler('dispositivos').done((r) => {
        raiz.empty();
        const caixa = $('<section class="content-box pn-painel">').appendTo(raiz);
        filtravel(caixa, [{ t: 'Risco', f: (d) => risco(d.risco) }, { t: 'Dispositivo', f: (d) => quem(d) + (d.quarentena ? ' <span class="pn-selo">Em quarentena</span>' : '') }, { t: 'Tipo', f: (d) => esc(d.tipo || 'Não identificado') }, { t: 'Fabricante', f: (d) => esc(d.fabricante) },
            { t: 'Destinos em 24 h', n: 1, f: (d) => num(d.destinos) }, { t: 'Enviado', n: 1, f: (d) => bytes(d.enviados) }, { t: 'Recebido', n: 1, f: (d) => bytes(d.recebidos) }, { t: 'Visto', f: (d) => ha(d.ultimo) }],
        r.dispositivos || [], (d) => [d.ip, d.nome, d.usuario, d.mac, d.tipo, d.fabricante].join(' '), (d) => abrirDispositivo(d.ip), 'Nenhum dispositivo visto ainda.', r.dominios);
    }).fail(falhou);

    // Aplicativos

    paginas.aplicativos = () => ler('catalogo').done((r) => {
        raiz.empty();
        const caixa = $(painel('Vistos em 7 dias', '', `<span class="pn-fraco">${num((r.aplicativos || []).length)} aplicativos no catálogo</span>`)).appendTo(raiz);
        filtravel(caixa, [{ t: 'Aplicativo', f: (a) => `<b>${esc(a.nome)}</b>` }, { t: 'Categoria', f: (a) => esc(a.categoria) }, { t: 'Dispositivos', n: 1, f: (a) => num(a.dispositivos) },
            { t: 'Acessos', n: 1, f: (a) => num(a.vezes) }, { t: '', f: (a) => `<a class="btn btn-xs btn-default" href="/ui/panthera/ensaio#${encodeURIComponent(a.id)}">Ensaiar bloqueio</a>` }],
        (r.aplicativos || []).filter((a) => a.vezes).sort((a, b) => b.vezes - a.vezes), (a) => a.nome + ' ' + a.categoria, null, 'Nenhum aplicativo do catálogo foi visto ainda.');
    }).fail(falhou);

    // Ensaio

    paginas.ensaio = () => ler('catalogo').done((r) => {
        const grupos = {};
        (r.aplicativos || []).forEach((a) => (grupos[a.categoria] = grupos[a.categoria] || []).push(a));
        raiz.html(`<section class="content-box pn-painel"><header><h2>O que aconteceria se você bloqueasse</h2></header>
            <p>Escolha o que pretende bloquear. O Panthera confere no tráfego dos últimos dias quem seria afetado. Nada é bloqueado aqui.</p>
            <form class="pn-form">
                <label>Bloquear <select class="form-control" name="tipo"><option value="aplicativo">Aplicativo</option><option value="dominio">Domínio</option><option value="endereco">Endereço ou rede</option><option value="porta">Porta</option></select></label>
                <label class="pn-valor-app">Aplicativo <select class="form-control" name="app">${Object.entries(grupos).map(([g, l]) => `<optgroup label="${esc(g)}">${l.map((a) => `<option value="${esc(a.id)}">${esc(a.nome)}</option>`).join('')}</optgroup>`).join('')}</select></label>
                <label class="pn-valor-texto">Valor <input type="text" class="form-control" name="valor" autocomplete="off"></label>
                <label>Só para <input class="form-control" type="text" name="origens" placeholder="todos" autocomplete="off"></label>
                <label>Período <select class="form-control" name="dias"><option value="1">1 dia</option><option value="7" selected>7 dias</option><option value="30">30 dias</option></select></label>
                <button class="btn btn-primary" type="submit">Ensaiar</button>
            </form></section><div class="pn-resultado"></div>`);
        const f = raiz.find('form'), de = (n) => f.find(`[name=${n}]`);
        const exemplos = { dominio: 'exemplo.com.br', endereco: '203.0.113.0/24', porta: '3389' };
        const trocar = () => {
            const app = de('tipo').val() === 'aplicativo';
            f.find('.pn-valor-app').toggle(app); f.find('.pn-valor-texto').toggle(!app);
            de('valor').attr('placeholder', exemplos[de('tipo').val()] || '');
        };
        de('tipo').on('change', trocar); trocar();
        const ensaiar = () => mandar('ensaio', { tipo: de('tipo').val(), valor: de('tipo').val() === 'aplicativo' ? de('app').val() : de('valor').val().trim(), origens: de('origens').val(), dias: de('dias').val() }).done((x) => {
            const lugar = raiz.find('.pn-resultado').empty();
            if (!x.ok) { lugar.html(`<div class="alert alert-warning" role="alert">${esc(x.mensagem)}</div>`); return; }
            const titulo = x.dispositivos.length ? `${plural(x.dispositivos.length, 'dispositivo seria afetado', 'dispositivos seriam afetados')}` : 'Ninguém seria afetado';
            const caixa = $(painel(titulo, `<p>${x.horas ? `Com base em ${x.horas < 48 ? plural(x.horas, 'hora', 'horas') : plural(Math.round(x.horas / 24), 'dia', 'dias')} de tráfego` : 'Ainda não há tráfego registrado para comparar'}${x.vezes ? `: ${plural(x.vezes, 'acesso', 'acessos')}${x.bytes ? ', ' + bytes(x.bytes) : ''}` : ''}.</p>`)).appendTo(lugar);
            if (x.dispositivos.length) {
                caixa.append(tabela([{ t: 'Dispositivo', f: quem }, { t: 'Acessos', n: 1, f: (d) => num(d.vezes) }, { t: 'Mais acessados', f: (d) => esc(d.alvos.join(', ')) }, { t: 'Última hora com uso', f: (d) => ha(d.ultima) }], x.dispositivos, null, ''));
            }
        });
        f.on('submit', (e) => { e.preventDefault(); ensaiar(); });
        const pedido = decodeURIComponent(location.hash.slice(1));
        if (pedido && de('app').find(`option[value="${CSS.escape(pedido)}"]`).length) { de('app').val(pedido); ensaiar(); }
    }).fail(falhou);

    // Arquivos

    paginas.arquivos = () => ler('arquivos').done((r) => {
        raiz.html(`<section class="content-box pn-painel"><header><h2>Limpar um documento</h2></header>
            <p>Tira macros, scripts e objetos embutidos de PDF, Word, Excel, PowerPoint e RTF. O documento não sai do firewall.</p>
            <form class="pn-form"><label>Documento de até 16 MB <input class="form-control" type="file" accept=".pdf,.doc,.docx,.docm,.xls,.xlsx,.xlsm,.ppt,.pptx,.pptm,.rtf" required></label>
            <button class="btn btn-primary" type="submit">Limpar</button></form><div role="status"></div></section>`);
        raiz.find('form').on('submit', function (e) {
            e.preventDefault();
            const arquivo = $(this).find('input')[0].files[0], lugar = $(this).next();
            if (arquivo.size > 16 * 1024 * 1024) { lugar.html(vazio('O documento passa de 16 MB.')); return; }
            lugar.html('<p class="pn-vazio"><i class="fa fa-spinner fa-pulse"></i> Limpando</p>');
            const leitor = new FileReader();
            leitor.onload = () => mandar('limpar', { nome: arquivo.name, dados: leitor.result.split(',')[1] || '' }).done((x) => {
                if (!x.ok) { lugar.html(vazio(x.mensagem)); return; }
                if (!x.removido.length) { lugar.html(vazio('Nada de ativo encontrado. O documento original pode ser usado.')); return; }
                const bruto = Uint8Array.from(atob(x.dados), (c) => c.charCodeAt(0));
                lugar.html(`<p style="margin-top:12px">Saiu do documento: <b>${esc(x.removido.join(', '))}</b>.</p>`).append(
                    $('<a class="btn btn-primary">').text('Baixar documento limpo').attr({ href: URL.createObjectURL(new Blob([bruto])), download: arquivo.name.replace(/(\.[^.]*)?$/, '-limpo$1') }));
            }).fail(() => lugar.html(vazio('O firewall não conseguiu receber o documento.')));
            leitor.readAsDataURL(arquivo);
        });
        const nomes = { limpo: ['baixo', 'Limpo'], suspeito: ['alto', 'Suspeito'], malicioso: ['critico', 'Malicioso'], desarmado: ['medio', 'Limpo na entrega'] };
        const caixa = $('<section class="content-box pn-painel">').appendTo(raiz);
        filtravel(caixa, [{ t: 'Resultado', f: (a) => `<span class="pn-risco pn-${(nomes[a.veredito] || nomes.limpo)[0]}">${(nomes[a.veredito] || nomes.limpo)[1]}</span>` }, { t: 'Arquivo', f: (a) => `<b>${esc(a.nome)}</b><br><span class="pn-fraco pn-hash">${esc(a.sha256)}</span>` },
            { t: 'Motivo', f: (a) => esc(a.motivo) }, { t: 'Tamanho', n: 1, f: (a) => bytes(a.tamanho) }, { t: 'Quem baixou', f: (a) => esc(a.cliente) }, { t: 'De onde', f: (a) => esc(a.servidor) }, { t: 'Quando', f: (a) => data(a.quando) }],
        r.arquivos || [], (a) => [a.nome, a.sha256, a.cliente, a.servidor, a.motivo, a.veredito].join(' '), null, 'Nenhum arquivo examinado ainda. Só passam por aqui arquivos baixados sem criptografia ou pelo proxy.');
    }).fail(falhou);

    // Bloqueios

    paginas.acoes = () => ler('acoes').done((r) => {
        raiz.html(`<section class="content-box pn-painel"><header><h2>Bloquear agora</h2></header><form class="pn-form">
            <label>Endereço IP <input class="form-control" type="text" name="alvo" autocomplete="off" required></label>
            <label>Ação <select class="form-control" name="tipo"><option value="quarentena">Isolar dispositivo da rede</option><option value="bloqueio">Bloquear endereço externo</option></select></label>
            <button class="btn btn-primary" type="submit">Continuar</button></form></section>`);
        raiz.find('form').on('submit', function (e) {
            e.preventDefault();
            agir($(this).find('[name=tipo]').val(), $(this).find('[name=alvo]').val().trim(), 'Ação manual', paginas.acoes);
        });
        const caixa = $(painel('Histórico', '')).appendTo(raiz);
        filtravel(caixa, [{ t: 'Situação', f: (a) => a.ativa ? '<span class="pn-selo">Ativo</span>' : `<span class="pn-fraco">${a.desfeita ? 'Desfeito' : 'Venceu'}</span>` }, { t: 'Ação', f: (a) => a.tipo === 'quarentena' ? 'Quarentena' : 'Bloqueio' },
            { t: 'Endereço', f: (a) => `<b>${esc(a.alvo)}</b>` }, { t: 'Motivo', f: (a) => esc(a.motivo) }, { t: 'Quem', f: (a) => esc(a.autor) }, { t: 'Quando', f: (a) => data(a.quando) }, { t: 'Até', f: (a) => a.expira ? data(a.expira) : 'Desfazer' },
            { t: '', f: (a) => a.ativa ? `<button class="btn btn-xs btn-default" data-desfazer="${Number(a.id)}">Desfazer</button>` : '' }],
        r.acoes || [], (a) => [a.alvo, a.motivo, a.autor].join(' '), null, 'Nada foi bloqueado até agora.');
        caixa.on('click', '[data-desfazer]', function () { mandar('desfazer/' + $(this).data('desfazer')).done((x) => conferir(x, paginas.acoes)); });
    }).fail(falhou);

    // Assistente

    paginas.assistente = () => {
        raiz.html(`<section class="content-box pn-painel pn-conversa"><div class="pn-falas" aria-live="polite"></div>
            <form class="pn-pergunta"><input class="form-control" type="text" maxlength="500" autocomplete="off" placeholder="Pergunte sobre a sua rede" aria-label="Pergunta" required><button class="btn btn-primary" type="submit">Perguntar</button></form></section>`);
        const falas = raiz.find('.pn-falas'), campo = raiz.find('input');
        const exemplos = (lista) => {
            const caixa = $('<div class="pn-acoes pn-fim">');
            lista.forEach((t) => caixa.append($('<button class="btn btn-xs btn-default" type="button">').text(t).on('click', () => perguntar(t))));
            return caixa;
        };
        const descer = () => falas.scrollTop(falas[0].scrollHeight);
        const acao = ([tipo, alvo, rotulo]) => $('<button class="btn btn-xs btn-primary" type="button">').text(rotulo).on('click', function () {
            const feito = () => $(this).replaceWith('<span class="pn-certo">Feito</span>');
            if (tipo === 'desfazer') { pedir(rotulo, '<p>O endereço volta a ter acesso agora.</p>', 'Liberar', () => mandar('desfazer/' + Number(alvo)).done((x) => conferir(x, feito))); }
            else { agir(tipo, alvo, 'Pedido pelo assistente', feito); }
        });
        function perguntar(texto) {
            falas.append($('<p class="pn-eu">').text(texto));
            const espera = $('<div class="pn-ela"><i class="fa fa-spinner fa-pulse" aria-label="Pensando"></i></div>').appendTo(falas);
            descer();
            mandar('perguntar', { pergunta: texto }).done((r) => {
                espera.empty().append($('<p>').text(r.texto || r.mensagem));
                if (r.modelo) { espera.append($('<p class="pn-fraco">').text(`Resposta do modelo ${r.modelo}. Ele pode inventar fatos: confira antes de usar.`)); }
                if (r.linhas && r.linhas.length) { espera.append(tabela(r.colunas.map((t, i) => ({ t: t, f: (l) => esc(l[i]) })), r.linhas, null, '')); }
                const botoes = $('<div class="pn-acoes pn-fim">');
                (r.acoes || []).forEach((a) => botoes.append(acao(a)));
                (r.telas || []).forEach(([t, u]) => botoes.append($('<a class="btn btn-xs btn-default">').text(t).attr('href', u)));
                if (botoes.children().length) { espera.append(botoes); }
                if (r.exemplos) { espera.append(exemplos(r.exemplos)); }
                descer();
            }).fail(() => { espera.text('O motor não respondeu. Tente de novo.'); });
        }
        falas.append($('<div class="pn-ela">').append('<p>Respondo com os dados deste firewall. Nada muda sem você confirmar.</p>', exemplos(['Como está a rede?', 'Tem algum incidente?', 'Quem mais usou a internet esta semana?', 'O que devo corrigir primeiro?'])));
        raiz.find('form').on('submit', (e) => { e.preventDefault(); const t = campo.val().trim(); if (t) { campo.val(''); perguntar(t); } });
        campo.trigger('focus');
    };

    // Gestão central

    paginas.frota = () => {
        $('#pn-impressao').off('click').on('click', () => pedir('Ler impressão digital', '<label for="pn-url">Endereço do firewall</label><input id="pn-url" class="form-control" type="url" placeholder="https://192.168.50.1">', 'Ler', (d) => {
            mandar('frota_impressao', { url: d.getModalBody().find('#pn-url').val().trim() }).done((x) => {
                if (x.ok) { BootstrapDialog.show({ type: BootstrapDialog.TYPE_PRIMARY, title: 'Impressão digital', message: `<p>Compare com a do certificado no outro firewall, em Sistema, Certificados. Se for igual, cole no cadastro.</p><p class="pn-hash" style="user-select:all">${esc(x.impressao)}</p>`, buttons: [{ label: 'Fechar', action: (j) => j.close() }] }); }
                else { avisar('Não foi possível concluir', x.mensagem); }
            });
        }));
        ler('frota').done((r) => {
            const lista = r.firewalls || [];
            if (!lista.length) { raiz.html(vazio('Cadastre abaixo os outros firewalls para acompanhar todos daqui.')); return; }
            const bons = lista.filter((f) => f.ok), graves = bons.reduce((s, f) => s + f.graves, 0);
            const cartao = (rotulo, valor, nota) => `<div class="content-box"><span>${rotulo}</span><b>${valor}</b><em>${nota}</em></div>`;
            raiz.html(`<div class="pn-numeros">${cartao('Firewalls', num(lista.length), `${num(bons.length)} respondendo`)}${cartao('Incidentes abertos', num(bons.reduce((s, f) => s + f.abertos, 0)), `${num(graves)} graves`)}
                ${cartao('Menor nota', bons.length ? num(Math.min(...bons.map((f) => f.nota))) : '-', 'de 100')}${cartao('Sem proteção', num(bons.filter((f) => !f.ligado || !f.rodando || !f.inspecao).length), 'motor ou inspeção parados')}</div>`);
            raiz.append($(painel('Situação', '')).append(tabela([
                { t: 'Firewall', f: (f) => `<b>${esc(f.nome)}</b><br><span class="pn-fraco">${esc(f.ok ? f.versao : f.url)}</span>` },
                { t: 'Estado', f: (f) => !f.ok ? `<span class="pn-errado">${esc(f.mensagem)}</span>${f.visto ? `<br><span class="pn-fraco">visto ${ha(f.visto)}</span>` : ''}` : f.ligado && f.rodando && !f.inspecao ? '<span class="pn-errado">Inspeção parada</span>' : f.ligado && f.rodando ? '<span class="pn-certo">Protegendo</span>' : '<span class="pn-errado">Desligado</span>' },
                { t: 'Nota', n: 1, f: (f) => f.ok ? `${num(f.nota)} ${esc(f.conceito)}` : '' }, { t: 'Abertos', n: 1, f: (f) => f.ok ? num(f.abertos) : '' }, { t: 'Graves', n: 1, f: (f) => f.ok ? num(f.graves) : '' },
                { t: '', f: (f) => `<a class="btn btn-xs btn-default" target="_blank" rel="noopener noreferrer" href="${/^https:/.test(f.url) ? esc(f.url.replace(/\/$/, '')) : '#'}/ui/panthera/">Abrir</a>` }
            ], lista, null, '')));
            const resultado = (titulo, itens) => BootstrapDialog.show({ type: BootstrapDialog.TYPE_PRIMARY, title: esc(titulo), buttons: [{ label: 'Fechar', action: (d) => d.close() }],
                message: $('<div>').append(tabela([{ t: 'Firewall', f: (x) => esc(x.nome) }, { t: 'Resultado', f: (x) => `<span class="${x.ok ? 'pn-certo' : 'pn-errado'}">${esc(x.mensagem || (x.ok ? 'Aplicado.' : 'Falhou.'))}</span>` }], itens, null, '')) });
            const acoes = $(`<section class="content-box pn-painel"><header><h2>Fazer em todos</h2></header><form class="pn-form"><label>Bloquear endereço externo <input class="form-control" type="text" autocomplete="off" required></label>
                <label>Por quanto tempo <select class="form-control"><option value="1440">1 dia</option><option value="10080">7 dias</option><option value="0">Até alguém desfazer</option></select></label>
                <button class="btn btn-primary" type="submit">Bloquear em todos</button><button class="btn btn-default" type="button">Enviar regras daqui</button></form></section>`).appendTo(raiz);
            acoes.find('form').on('submit', (e) => {
                e.preventDefault();
                const ip = acoes.find('input').val().trim(), minutos = acoes.find('select').val();
                pedir('Bloquear em todos', `<p>Nenhuma rede deste firewall e de ${plural(lista.length, 'outro', 'outros')} vai conseguir falar com <b>${esc(ip)}</b>.</p>`, 'Bloquear', () => mandar('frota_bloquear', { alvo: ip, minutos: minutos }).done((x) => {
                    if (x.ok) { resultado('Bloqueio de ' + ip, [{ nome: 'Este firewall', ...x.aqui }].concat(x.resultados)); } else { avisar('Não foi possível concluir', x.mensagem); }
                }));
            });
            acoes.find('[type=button]').on('click', () => pedir('Enviar regras daqui', '<p>Copia as regras de aplicativos e as listas de ameaças deste firewall. As que têm o mesmo nome lá são trocadas; as outras ficam como estão. Regras ligadas a um domínio virtual não são enviadas.</p>'
                + lista.map((f) => `<label class="pn-opcao"><input type="checkbox" value="${esc(f.uuid)}" ${f.ok ? 'checked' : 'disabled'}> ${esc(f.nome)}</label>`).join(''), 'Enviar', (d) => {
                const escolhidos = d.getModalBody().find('input:checked').map((_, i) => i.value).get().join(',');
                const espera = BootstrapDialog.show({ title: 'Enviando', message: 'Leva até um minuto por firewall.', closable: false });
                mandar('frota_enviar', { firewalls: escolhidos }).done((x) => { if (x.ok) { resultado('Envio das regras', x.resultados); } else { avisar('Não foi possível concluir', x.mensagem); } })
                    .fail(() => avisar('Não foi possível concluir', 'O envio demorou demais. Confira nos outros firewalls.')).always(() => espera.close());
            }));
            copiarConfiguracao(lista);
            const todos = bons.flatMap((f) => f.incidentes.map((i) => ({ ...i, onde: f.nome, url: f.url }))).sort((a, b) => b.risco - a.risco);
            raiz.append($(painel('Incidentes de todos', '')).append(tabela([{ t: 'Risco', f: (i) => risco(i.risco) }, { t: 'Firewall', f: (i) => esc(i.onde) }, { t: 'Dispositivo', f: quem }, { t: 'O que houve', f: (i) => `<span class="pn-largo">${esc(i.titulo)}</span>` }, { t: 'Quando', f: (i) => ha(i.atualizado) }], todos.slice(0, 50), null, 'Nenhum incidente aberto.')));
        }).fail(falhou);
    };

    // Configuração inteira: compara, aplica e acompanha até a confirmação

    function copiarConfiguracao(lista) {
        const caixa = $(painel('Copiar a configuração daqui', '<div class="pn-copia"></div>')).appendTo(raiz).find('.pn-copia');
        const fases = { enviando: 'Enviando', aplicando: 'Aplicando e conferindo o acesso', pronto: 'Aplicado e confirmado', desfeito: 'Desfeito', erro: 'Não aplicado' };
        const andamento = $('<div>');
        const acompanhar = () => ler('config_envio').done((e) => {
            const itens = Object.values(e.firewalls || {});
            if (!itens.length || Date.now() / 1000 - e.quando > 86400) { return; }
            const parado = Date.now() / 1000 - (e.visto || e.quando) > 180;
            const correndo = (f) => !parado && (f.fase === 'enviando' || f.fase === 'aplicando');
            andamento.html(`<h3>Último envio, ${ha(e.quando)}</h3>`).append(tabela([{ t: 'Firewall', f: (f) => esc(f.nome) }, { t: 'Resultado', f: (f) => `${correndo(f) ? '<i class="fa fa-spinner fa-pulse"></i> ' : ''}<span class="${f.ok ? 'pn-certo' : correndo(f) ? '' : 'pn-errado'}">${esc(f.mensagem || (parado ? 'Interrompido. Confira no outro firewall.' : fases[f.fase] || ''))}</span>` }], itens, null, ''));
            if (itens.some(correndo)) { setTimeout(acompanhar, 3000); } else { caixa.find('button').prop('disabled', false); }
        });
        ler('config_secoes').done((r) => {
            const opcao = (s) => `<label class="pn-opcao"><input type="checkbox" name="secao" value="${esc(s.id)}"> ${esc(s.nome)}</label>`;
            const comuns = (r.secoes || []).filter((s) => !s.de_cada_um), proprias = (r.secoes || []).filter((s) => s.de_cada_um);
            caixa.append(`<p>O que você marcar fica igual ao daqui. Se a mudança cortar o acesso, o outro firewall volta sozinho ao que era em 90 segundos.</p>
                <form><div class="pn-duas"><fieldset><legend>O que copiar</legend>${comuns.map(opcao).join('')}<details><summary>Costuma ser diferente em cada lugar</summary>${proprias.map(opcao).join('')}</details></fieldset>
                <fieldset><legend>Para onde</legend>${lista.map((f) => `<label class="pn-opcao"><input type="checkbox" name="firewall" value="${esc(f.uuid)}" ${f.ok ? '' : 'disabled'}> ${esc(f.nome)}</label>`).join('')}</fieldset></div>
                <div class="pn-acoes pn-fim"><button class="btn btn-primary" type="submit">Comparar</button></div></form><p class="pn-fraco">Contas, certificados e acesso ao painel nunca são copiados.</p>`, andamento);
            acompanhar();
            caixa.find('form').on('submit', (e) => {
                e.preventDefault();
                const marcados = (nome) => caixa.find(`[name=${nome}]:checked`).map((_, i) => i.value).get().join(',');
                const corpo = { secoes: marcados('secao'), firewalls: marcados('firewall') };
                const b = caixa.find('button').prop('disabled', true).html('<i class="fa fa-spinner fa-pulse"></i> Comparando');
                mandar('config_comparar', corpo).done((x) => {
                    if (!x.ok) { avisar('Não foi possível concluir', x.mensagem); return; }
                    const bons = x.firewalls.filter((f) => f.ok && f.secoes.some((s) => s.total));
                    const sinal = { entra: ['fa-plus pn-certo', 'Entra'], muda: ['fa-pencil', 'Muda'], sai: ['fa-minus pn-errado', 'Sai'] };
                    const html = x.firewalls.map((f) => `<h3>${esc(f.nome)}</h3>` + (!f.ok ? `<p class="pn-errado">${esc(f.mensagem)}</p>` : (f.atencao || []).map((a) => `<p class="pn-errado">${esc(a)}</p>`).join('')
                        + f.secoes.map((s) => s.total ? `<details class="pn-sinal"><summary><span>${esc(s.nome)}</span><span class="pn-fraco">${plural(s.total, 'mudança', 'mudanças')}</span></summary><ul class="pn-lista">${s.mudancas.map((m) => `<li><i class="fa ${sinal[m.tipo][0]}" aria-label="${sinal[m.tipo][1]}"></i> ${esc(m.nome)}</li>`).join('')}${s.total > s.mudancas.length ? `<li class="pn-fraco">e mais ${num(s.total - s.mudancas.length)}</li>` : ''}</ul></details>` : `<p class="pn-fraco">${esc(s.nome)}: já está igual.</p>`).join(''))).join('');
                    if (!bons.length) { BootstrapDialog.show({ type: BootstrapDialog.TYPE_PRIMARY, title: 'Comparação', message: html, buttons: [{ label: 'Fechar', action: (d) => d.close() }] }); return; }
                    pedir('O que vai mudar', html, 'Aplicar', () => mandar('config_enviar', { secoes: corpo.secoes, firewalls: bons.map((f) => f.uuid).join(',') }).done((y) => {
                        if (y.ok) { caixa.find('button').prop('disabled', true); setTimeout(acompanhar, 2500); } else { avisar('Não foi possível concluir', y.mensagem); }
                    }));
                }).fail(() => avisar('Não foi possível concluir', 'A comparação demorou demais.')).always(() => b.prop('disabled', false).text('Comparar'));
            });
        });
    }

    // Nota de segurança

    paginas.postura = () => ler('postura').done((r) => {
        if (!r.itens) { falhou(); return; }
        const falta = r.itens.filter((i) => !i.certo), certo = r.itens.filter((i) => i.certo);
        const ganho = falta.slice(0, 3).reduce((s, i) => s + i.peso, 0) / r.itens.reduce((s, i) => s + i.peso, 0) * 100;
        const linha = (i) => `<details class="pn-sinal"><summary><span><i class="fa ${i.certo ? 'fa-check pn-certo' : 'fa-times pn-errado'}" aria-label="${i.certo ? 'Certo' : 'Falta'}"></i> ${esc(i.titulo)}</span><span class="pn-fraco">${esc(i.area)}</span></summary>
            <p>${esc(i.porque)}</p>${i.certo ? '' : `<p><b>Como corrigir:</b> ${esc(i.corrigir)}</p><p><a class="btn btn-xs btn-primary" href="${esc(i.tela)}">Abrir a tela</a></p>`}<p class="pn-fraco">Relacionado a ${esc(i.normas)}</p></details>`;
        raiz.html(`<section class="content-box pn-nota"><b>${num(r.nota)}</b><div><h2>Conceito ${esc(r.conceito)}</h2><p>${falta.length ? `Corrigir os ${Math.min(3, falta.length)} primeiros itens leva a nota a ${num(Math.min(100, Math.round(r.nota + ganho)))}.` : 'Tudo o que é conferido aqui está certo.'}</p></div></section>
            <div class="pn-duas">${painel('A corrigir', falta.map(linha).join('') || vazio('Nada a corrigir.'))}${painel('Certo', certo.map(linha).join('') || vazio('Nenhum item certo ainda.'))}</div>`);
    }).fail(falhou);

    // Relatório

    paginas.relatorio = (dias = 7) => ler('relatorio/' + Number(dias)).done((r) => {
        if (!r.ok) { falhou(); return; }
        const dia = (s) => new Date(s * 1000).toLocaleDateString('pt-BR');
        const i = r.incidentes, a = r.arquivos;
        const cartao = (rotulo, valor, nota) => `<div class="content-box"><span>${rotulo}</span><b>${valor}</b><em>${nota}</em></div>`;
        const linhas = (itens, f) => '<ul class="pn-lista">' + itens.map((x) => `<li>${f(x)}</li>`).join('') + '</ul>';
        raiz.html(`<div class="pn-acoes pn-so-tela"><select class="form-control pn-busca" aria-label="Período"><option value="1">1 dia</option><option value="7">7 dias</option><option value="30">30 dias</option><option value="90">90 dias</option></select>
            <button class="btn btn-primary">Imprimir ou salvar em PDF</button></div>
            <header class="pn-capa"><h2>Relatório de segurança da rede</h2><p>${esc(r.empresa)}, de ${dia(r.inicio)} a ${dia(r.fim)}${r.dados_desde && r.dados_desde - r.inicio > 86400 ? `. Há dados desde ${dia(r.dados_desde)}` : ''}.</p></header>
            <div class="pn-numeros">${cartao('Nota de segurança', `${num(r.nota)} <small>${esc(r.conceito)}</small>`, 'de 100')}${cartao('Incidentes', num(i.total), `${num(i.graves)} graves, ${num(i.resolvidos)} resolvidos`)}
                ${cartao('Dispositivos', num(r.dispositivos), plural(r.novos, 'novo', 'novos'))}${cartao('Arquivos perigosos', num((a.malicioso || 0) + (a.suspeito || 0)), `de ${num((a.malicioso || 0) + (a.suspeito || 0) + (a.limpo || 0))} examinados`)}</div>
            ${painel('Incidentes mais graves', '<div class="pn-piores"></div>')}
            <div class="pn-duas">${painel('Etapas de ataque observadas', r.fases.length ? r.fases.map((f) => `<h3>${esc(f.fase)}</h3>${linhas(f.sinais, (s) => `${esc(s.nome)}: ${plural(s.dispositivos, 'dispositivo', 'dispositivos')}`)}`).join('') : vazio('Nenhuma.'))}
                ${painel('O que corrigir primeiro', r.pendencias.length ? linhas(r.pendencias, (p) => `<b>${esc(p.titulo)}</b><br>${esc(p.corrigir)} <span class="pn-fraco">${esc(p.normas)}</span>`) : vazio('Nada pendente.'))}
                ${painel('Aplicativos mais usados', r.aplicativos.length ? linhas(r.aplicativos, (x) => `${esc(x.nome)}: ${plural(x.dispositivos, 'dispositivo', 'dispositivos')}`) : vazio('Nenhum aplicativo do catálogo foi visto.'))}
                ${painel('Aparelhos na rede', r.tipos.length ? linhas(r.tipos, (t) => `${esc(t.tipo)}: ${num(t.n)}`) : vazio('Nenhum.'))}</div>
            <p class="pn-fraco">Resposta no período: ${plural(r.acoes.quarentena || 0, 'quarentena', 'quarentenas')} e ${plural(r.acoes.bloqueio || 0, 'bloqueio', 'bloqueios')}. Tráfego observado: ${bytes(r.trafego)}.</p>`);
        raiz.find('.pn-piores').append(tabela([{ t: 'Risco máximo', f: (x) => risco(x.maximo) }, { t: 'Dispositivo', f: quem }, { t: 'O que houve', f: (x) => esc(x.titulo) }, { t: 'Quando', f: (x) => data(x.aberto) },
            { t: 'Situação', f: (x) => x.estado === 'resolvido' ? 'Resolvido' : 'Aberto' }], r.piores, null, 'Nenhum incidente no período.'));
        raiz.find('select').val(String(r.dias)).on('change', function () { paginas.relatorio($(this).val()); });
        raiz.find('.pn-so-tela button').on('click', () => window.print());
    }).fail(falhou);

    // Módulos

    paginas.modulos = () => ler('modulos').done((r) => {
        raiz.html('<div class="pn-duas"></div>');
        const grupos = {};
        (r.modulos || []).forEach((m) => (grupos[m.grupo] = grupos[m.grupo] || []).push(m));
        Object.entries(grupos).forEach(([g, itens]) => {
            const caixa = $(painel(g, ''));
            itens.forEach((m) => {
                const l = $(`<div class="pn-modulo"><div><b>${esc(m.nome)}</b><span class="pn-fraco">${esc(m.motor)}</span></div></div>`);
                if (m.instalado) { l.append(`<a class="btn btn-xs btn-default" href="${esc(m.tela)}">Abrir</a>`); }
                else {
                    l.append($('<button class="btn btn-xs btn-primary">').text('Instalar').on('click', () => pedir('Instalar ' + m.nome, `<p>Instala o pacote oficial <b>${esc(m.pacote)}</b> do repositório do OPNsense. Depois de instalado, ele ainda precisa ser configurado.</p>`, 'Instalar',
                        () => $.post('/api/core/firmware/install/' + encodeURIComponent(m.pacote)).done(() => acompanhar(l)))));
                }
                caixa.append(l);
            });
            raiz.find('.pn-duas').append(caixa);
        });
    }).fail(falhou);

    function acompanhar(l) {
        l.find('button').prop('disabled', true).html('<i class="fa fa-spinner fa-pulse"></i> Instalando');
        const olhar = () => $.getJSON('/api/core/firmware/upgradestatus').done((s) => {
            if (s.status === 'done') {
                if (/out of date/i.test(s.log || '')) { avisar('Atualize o OPNsense primeiro', 'Há uma versão nova do sistema. Instalar módulos antes de atualizar pode quebrar o firewall. Atualize em Sistema, Firmware e tente de novo.'); }
                paginas.modulos();
            } else if (s.status === 'error') { avisar('Instalação', 'A instalação falhou. Veja Sistema, Firmware.'); paginas.modulos(); } else { setTimeout(olhar, 2000); }
        }).fail(() => setTimeout(olhar, 4000));
        setTimeout(olhar, 2000);
    }

    // Gerenciamento: usa as APIs do próprio OPNsense, que conferem a permissão de cada conta

    paginas.gerenciamento = () => {
        const nucleo = (caminho) => $.ajax({ url: '/api/' + caminho, dataType: 'json', cache: false }).then((r) => r, () => $.Deferred().resolve(null));
        $.when(nucleo('diagnostics/system/system_information'), nucleo('diagnostics/system/system_time'), nucleo('diagnostics/system/system_resources'), nucleo('diagnostics/system/system_disk'),
            nucleo('core/service/search'), nucleo('panthera/central/administradores'), nucleo('core/backup/backups/this')).done((info, tempo, recursos, disco, servicos, admins, copias) => {
            const semAcesso = 'Sua conta não tem permissão para ver isto.';
            const mem = recursos && recursos.memory ? Math.round(100 * recursos.memory.used / recursos.memory.total) : null;
            const raizDisco = ((disco || {}).devices || []).find((d) => d.mountpoint === '/');
            const lista = ((servicos || {}).rows || []).sort((a, b) => a.running - b.running || a.description.localeCompare(b.description));
            const parados = lista.filter((s) => !s.running).length;
            const numero = (rotulo, valor, nota, destino) => `<a class="content-box" href="${destino}"><span>${rotulo}</span><b>${esc(valor)}</b><em>${esc(nota)}</em></a>`;
            raiz.empty().append(`<div class="pn-numeros">
                ${numero('Memória em uso', mem === null ? '-' : mem + '%', recursos ? bytes(recursos.memory.used) + ' de ' + bytes(recursos.memory.total) : semAcesso, '/ui/diagnostics/systemhealth')}
                ${numero('Disco em uso', raizDisco ? raizDisco.used_pct + '%' : '-', raizDisco ? bytes(raizDisco.available_bytes) + ' livres' : semAcesso, '/ui/diagnostics/systemhealth')}
                ${numero('Ligado há', tempo ? String(tempo.uptime).replace(/days?/, 'dias').replace(/(:\d\d):\d\d$/, '$1') : '-', tempo ? 'carga ' + tempo.loadavg : semAcesso, '/ui/diagnostics/activity')}
                ${numero('Serviços parados', servicos ? parados : '-', servicos ? 'de ' + lista.length : semAcesso, '#pn-servicos')}
            </div><div class="pn-duas"><div class="pn-col-a"></div><div class="pn-col-b"></div></div>`);

            const botao = (s, acao, texto) => `<button class="btn btn-xs btn-default" data-acao="${acao}" data-nome="${esc(s.name)}" data-id="${esc(s.id)}" data-texto="${esc(s.description)}">${texto}</button>`;
            const quadro = $(painel('Serviços', '')).attr('id', 'pn-servicos').append(tabela([
                { t: 'Serviço', f: (s) => esc(s.description) },
                { t: 'Situação', f: (s) => s.running ? '<span class="pn-certo">Rodando</span>' : '<span class="pn-errado">Parado</span>' },
                { t: '', n: 1, f: (s) => s.locked ? '<span class="pn-fraco">essencial</span>' : s.running ? botao(s, 'restart', 'Reiniciar') + ' ' + botao(s, 'stop', 'Parar') : botao(s, 'start', 'Iniciar') }
            ], lista, null, servicos ? 'Nenhum serviço encontrado.' : semAcesso));
            quadro.on('click', '[data-acao]', function () {
                const b = $(this), d = b.data();
                const fazer = () => {
                    b.prop('disabled', true).html('<i class="fa fa-spinner fa-pulse"></i>');
                    const caminho = [d.acao, d.nome].concat(d.id !== '' && d.id !== d.nome ? [d.id] : []).map(encodeURIComponent).join('/');
                    $.post('/api/core/service/' + caminho).fail(() => avisar('Não foi possível concluir', 'O firewall recusou o pedido.')).always(() => setTimeout(paginas.gerenciamento, 1500));
                };
                if (d.acao === 'start') { fazer(); return; }
                pedir(`${d.acao === 'stop' ? 'Parar' : 'Reiniciar'} ${d.texto}`, `<p>${d.acao === 'stop' ? 'O que depende deste serviço deixa de funcionar até você iniciar de novo.' : 'O serviço fica fora do ar por alguns segundos.'}</p>`, d.acao === 'stop' ? 'Parar' : 'Reiniciar', fazer);
            });
            raiz.find('.pn-col-a').append(quadro);

            const atalho = (texto, destino) => `<a class="btn btn-default" href="${destino}">${texto}</a>`;
            const cartao = (titulo, corpo, botoes) => $(painel(titulo, '')).append(corpo, `<div class="pn-acoes pn-fim">${botoes}</div>`);
            const energia = cartao('Sistema', `<p>${info ? info.versions.map(esc).join('<br>') : semAcesso}</p>`, atalho('Atualizações', '/ui/core/firmware#updates')
                + '<button class="btn btn-default" data-energia="reboot">Reiniciar</button><button class="btn btn-default" data-energia="halt">Desligar</button>');
            energia.on('click', '[data-energia]', function () {
                const desligar = $(this).data('energia') === 'halt';
                pedir(desligar ? 'Desligar o firewall' : 'Reiniciar o firewall', `<p>${desligar ? 'A rede inteira fica sem internet até alguém ligar o equipamento no local.' : 'A rede inteira fica sem internet por alguns minutos.'}</p>`, desligar ? 'Desligar' : 'Reiniciar',
                    () => $.post('/api/core/system/' + (desligar ? 'halt' : 'reboot')).done(() => raiz.html(vazio(desligar ? 'Desligando.' : 'Reiniciando. Recarregue a página em alguns minutos.')))
                        .fail(() => avisar('Não foi possível concluir', 'O firewall recusou o pedido.')));
            });
            const sim = (v) => v ? '<span class="pn-certo">sim</span>' : '<span class="pn-errado">não</span>';
            raiz.find('.pn-col-b').append(energia,
                cartao('Administradores', tabela([{ t: 'Conta', f: (a) => `<b>${esc(a.nome)}</b>${a.ativa ? '' : ' <span class="pn-fraco">desativada</span>'}` }, { t: 'Segundo fator', f: (a) => sim(a.segundo_fator) },
                    { t: 'Chave SSH', f: (a) => a.chave_ssh ? 'sim' : 'não' }, { t: 'Chaves de API', n: 1, f: (a) => num(a.chaves_api) }], (admins || {}).administradores || [], null, semAcesso),
                atalho('Contas', '/ui/auth/user') + atalho('Servidores de login', '/system_authservers.php') + atalho('Acesso ao painel', '/system_advanced_admin.php')),
                cartao('Cópia da configuração', $('<div>').append('<p class="pn-fraco">O arquivo contém senhas e chaves. Guarde em lugar seguro.</p>', tabela([{ t: 'Mudança', f: (c) => ha(c.time) }, { t: 'Quem', f: (c) => esc(String(c.username).replace(/@.*/, '')) }, { t: 'O quê', f: (c) => `<span class="pn-hash">${esc(c.description)}</span>` }],
                    ((copias || {}).items || []).slice(0, 5), null, copias ? 'Nenhuma cópia local ainda.' : semAcesso)),
                '<a class="btn btn-primary" href="/api/core/backup/download/this">Baixar cópia</a>' + atalho('Comparar e restaurar', '/ui/core/backup/history/this') + atalho('Cópia automática', '/diag_backup.php')),
                cartao('Atalhos', '', atalho('Regras', '/ui/firewall/filter') + atalho('Certificados', '/ui/trust/cert') + atalho('Registro do firewall', '/ui/diagnostics/log/core/filter') + atalho('Nota de segurança', '/ui/panthera/postura')));
        });
    };

    // Ajustes: situação das listas e avisos silenciados

    paginas.fontes = () => {
        ler('fontes').done((r) => {
            raiz.empty().append('<h2>Última atualização</h2>', tabela([{ t: 'Lista', f: (f) => esc(f.nome) }, { t: 'Itens', n: 1, f: (f) => num(f.quantidade) }, { t: 'Atualizada', f: (f) => f.atualizada ? ha(f.atualizada) : 'nunca' }, { t: 'Problema', f: (f) => esc(f.erro) }], r.fontes || [], null, 'Nenhuma lista baixada ainda.'),
                $('<button class="btn btn-default">').text('Atualizar agora').on('click', function () {
                    $(this).prop('disabled', true).html('<i class="fa fa-spinner fa-pulse"></i> Atualizando');
                    mandar('atualizar_fontes').always(paginas.fontes);
                }));
        });
        const silencios = () => ler('silencios').done((r) => {
            const lugar = $('#pn-silencios').empty().append(tabela([{ t: 'Aviso', f: (s) => esc(s.nome) }, { t: 'Dispositivo', f: (s) => esc(s.ip || 'todos') }, { t: 'Destino', f: (s) => esc(s.alvo) }, { t: 'Desde', f: (s) => data(s.quando) },
                { t: '', f: (s) => `<button class="btn btn-xs btn-default" data-reativar="${Number(s.id)}">Voltar a avisar</button>` }], r.silencios || [], null, 'Nenhum aviso foi silenciado.'));
            lugar.find('[data-reativar]').on('click', function () { mandar('reativar/' + $(this).data('reativar')).done(silencios); });
        });
        silencios();
        const avisos = () => ler('avisos').done((r) => {
            const nome = { email: 'E-mail', webhook: 'Webhook' };
            const lugar = $('#pn-avisos').html('<h2>Últimos envios</h2>').append(tabela([{ t: 'Quando', f: (a) => data(a.quando) }, { t: 'Por', f: (a) => nome[a.canal] || '' }, { t: 'Assunto', f: (a) => esc(a.assunto) },
                { t: 'Situação', f: (a) => a.enviado ? '<span class="pn-certo">enviado</span>' : `<span class="pn-errado">${a.tentativas >= 6 ? 'não enviado' : 'na fila'}</span> ${esc(a.erro)}` }], r.avisos || [], null, 'Nenhum aviso enviado ainda.'),
                $('<button class="btn btn-default" type="button">').text('Enviar teste').on('click', function () {
                    const b = $(this).prop('disabled', true).html('<i class="fa fa-spinner fa-pulse"></i> Enviando');
                    mandar('testar_avisos').done((x) => avisar('Teste de aviso', x.ok ? x.resultados.map((c) => `${nome[c.canal]}: ${c.mensagem}`).join(' ') : x.mensagem, x.ok && x.resultados.every((c) => c.ok) ? BootstrapDialog.TYPE_PRIMARY : undefined))
                        .fail(() => avisar('Teste de aviso', 'O motor não respondeu.')).always(() => b.prop('disabled', false).text('Enviar teste'));
                }));
            lugar.find('button').before('<p class="pn-fraco">O teste usa o que já foi aplicado.</p>');
        });
        avisos();
        const limpeza = () => ler('limpeza').done((r) => {
            const passo = (certo, texto, extra = '') => `<li><i class="fa ${certo ? 'fa-check pn-certo' : 'fa-times pn-errado'}" aria-label="${certo ? 'Certo' : 'Falta'}"></i> ${texto} ${certo ? '' : extra}</li>`;
            const lugar = $('#pn-limpeza').html(`<h2>${r.instalado && r.proxy && r.servico && r.ligado_no_proxy && r.https && r.quic ? 'Tudo pronto' : 'O que falta para funcionar'}</h2><ul class="pn-lista pn-passos">
                ${passo(r.instalado, 'Módulo Squid instalado', '<a href="/ui/panthera/modulos">Instalar</a>')}${passo(r.proxy, 'Proxy ligado', '<a href="/ui/proxy">Abrir o proxy</a>')}
                ${passo(r.servico, 'Limpeza ligada e rodando', '<span class="pn-fraco">Marque a opção acima e aplique.</span>')}${passo(r.ligado_no_proxy, 'Proxy usando a limpeza', r.instalado ? '<button class="btn btn-xs btn-primary" type="button">Ligar no proxy</button>' : '')}
                ${passo(r.https, 'Inspeção de HTTPS', '<span class="pn-fraco">Sem ela, só arquivos sem criptografia são limpos. Precisa do certificado do firewall nos dispositivos.</span>')}
                ${passo(r.quic, 'QUIC bloqueado', '<a href="#geral">Bloquear em Geral</a> <span class="pn-fraco">O QUIC passa por fora do proxy.</span>')}
                ${r.email ? passo(r.correio, 'E-mail passando pelo Postfix', '<a href="/ui/panthera/modulos">Abrir os módulos</a>') : ''}</ul><p class="pn-fraco">${plural(r.limpos, 'documento limpo', 'documentos limpos')} até agora.</p>`);
            const ligar = (trocar) => mandar('../ajustes/ligar_proxy', trocar ? { trocar: 1 } : {}).done((x) => {
                if (x.ok) { limpeza(); } else if (x.trocar) { pedir('Trocar o serviço de exame', `<p>${esc(x.mensagem)}</p>`, 'Trocar', () => ligar(true)); } else { avisar('Não foi possível concluir', x.mensagem); }
            });
            lugar.find('button').on('click', () => ligar(false));
            const aba = $('#pn-senha').html(`<h2>${r.senha && r.proxy && r.servico && r.senha_no_proxy && r.https && r.quic ? 'Tudo pronto' : 'O que falta para funcionar'}</h2><ul class="pn-lista pn-passos">
                ${passo(r.instalado, 'Módulo Squid instalado', '<a href="/ui/panthera/modulos">Instalar</a>')}${passo(r.proxy, 'Proxy ligado', '<a href="/ui/proxy">Abrir o proxy</a>')}
                ${passo(r.senha && r.servico, 'Vigia ligada e rodando', '<span class="pn-fraco">Marque a opção acima e aplique.</span>')}${passo(r.senha_no_proxy, 'Proxy usando a vigia', r.instalado ? '<button class="btn btn-xs btn-primary" type="button">Ligar no proxy</button>' : '')}
                ${passo(r.https, 'Inspeção de HTTPS', '<span class="pn-fraco">Quase todo login falso usa HTTPS. Precisa do certificado do firewall nos dispositivos.</span>')}${passo(r.quic, 'QUIC bloqueado', '<a href="#geral">Bloquear em Geral</a>')}</ul>`);
            aba.find('button').on('click', () => ligar(false));
        });
        limpeza();
        const logins = () => ler('logins').done((r) => {
            const fonte = { windows: 'Windows', radius: 'Wi-Fi ou switch' }, visto = r.fontes || {};
            const lugar = $('#pn-login').html(`<h2>Quem está onde</h2>${r.erro ? `<p class="pn-errado">Grupos do AD: ${esc(r.erro)}.</p>` : ''}`);
            lugar.append(tabela([{ t: 'Pessoa', f: (p) => `<b>${esc(p.usuario)}</b>` }, { t: 'Endereço', f: (p) => `${esc(p.ip)}${p.nome ? `<br><span class="pn-fraco">${esc(p.nome)}</span>` : ''}` }, { t: 'Entrou', f: (p) => ha(p.quando) }, { t: 'Por', f: (p) => fonte[p.fonte] || '' }], r.pessoas || [], null, r.ligado ? 'Nenhum login recebido ainda.' : 'Ligue a opção acima e aplique.'));
            if ((r.grupos || []).length) { lugar.append(`<p>Grupos lidos do AD: ${r.grupos.map((g) => `${esc(g.nome)} (${num(g.membros)})`).join(', ')}.</p>`); }
            lugar.append(`<h2>Ligar o controlador de domínio</h2><ol class="pn-lista"><li>Crie uma conta só para isso em <a href="/ui/auth/user">Sistema, Acesso, Usuários</a>, com a permissão "Panthera NGFW: avisar logins do domínio", e gere uma chave de API.</li>
                <li><a href="/ui/js/panthera/Panthera-Login.ps1" download>Baixe o coletor</a> em cada controlador de domínio.</li>
                <li>No PowerShell como administrador, rode:<br><code class="pn-hash">powershell -ExecutionPolicy Bypass -File .\\Panthera-Login.ps1 -Instalar -Firewall ${esc(location.origin)} -Chave SUA_CHAVE -Impressao IMPRESSAO_DO_CERTIFICADO</code></li></ol>
                <p class="pn-fraco">Último aviso do Windows: ${visto.windows ? ha(visto.windows) : 'nenhum'}.${r.radius ? ` Último aviso por RADIUS: ${visto.radius ? ha(visto.radius) : 'nenhum'}.` : ''}</p>`);
        });
        logins();
    };

    if (raiz.length && paginas[raiz.data('pagina')]) {
        raiz.html('<p class="pn-vazio"><i class="fa fa-spinner fa-pulse"></i> Carregando</p>');
        paginas[raiz.data('pagina')]();
    }
});
