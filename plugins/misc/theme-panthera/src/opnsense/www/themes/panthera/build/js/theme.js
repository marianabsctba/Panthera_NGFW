/* Assinatura do tema. Os créditos do OPNsense continuam no rodapé. */
document.addEventListener('DOMContentLoaded', function () {
    'use strict';
    const criar = function (classe) {
        const caixa = document.createElement('div');
        const nome = document.createElement('b');
        caixa.className = 'assinatura ' + classe;
        nome.textContent = 'marianabs';
        caixa.append('powered by ', nome);
        return caixa;
    };
    const menu = document.getElementById('mainmenu');
    const rodape = document.querySelector('.page-foot .container-fluid');
    const entrada = document.querySelector('.login-foot');
    if (menu) { menu.after(criar('assinatura-menu')); }
    if (rodape && !menu) { rodape.append(criar('assinatura-rodape')); }
    if (entrada) { entrada.append(criar('assinatura-entrada')); }
});
