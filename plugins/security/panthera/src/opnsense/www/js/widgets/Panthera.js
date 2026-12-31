/*
 * Copyright (C) 2026 marianabs
 * SPDX-License-Identifier: BSD-2-Clause
 */

export default class Panthera extends BaseTableWidget {
    constructor() {
        super();
        this.tickTimeout = 30;
    }

    getMarkup() {
        const $tabela = this.createTable('panthera-tabela', { headerPosition: 'left' });
        return $('<div></div>').append($tabela);
    }

    async onWidgetTick() {
        const r = await this.ajaxCall('/api/panthera/central/resumo');
        const texto = (t) => $('<span>').text(t).prop('outerHTML');
        if (!r || r.ligado === undefined) {
            super.updateTable('panthera-tabela', [['Situação', texto('O motor não respondeu')]]);
            return;
        }
        const pior = r.incidentes.length ? r.incidentes[0] : null;
        super.updateTable('panthera-tabela', [
            ['Situação', texto(!r.ligado ? 'Desligado' : !r.rodando ? 'Parado' : r.conter ? 'Contendo ameaças' : 'Observando')],
            ['Incidentes', texto(String(r.abertos))],
            ['Mais grave', texto(pior ? `${pior.nome || pior.ip}: ${pior.titulo}` : 'Nenhum')],
            ['Em quarentena', texto(String(r.em_quarentena))],
            ['Nota de segurança', texto(`${r.nota} (${r.conceito})`)]
        ]);
    }
}
