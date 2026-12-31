// Gera o tema Panthera a partir do tema escuro oficial do OPNsense.
// Uso: node ferramentas/gerar-tema.mjs <pasta do opnsense/core>
// Rode de novo a cada versão nova do OPNsense: os componentes novos entram sozinhos.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const aqui = dirname(fileURLToPath(import.meta.url));
const origem = join(process.argv[2], 'src/opnsense/www/themes/opnsense-dark/build');
const destino = join(aqui, '../plugins/misc/theme-panthera/src/opnsense/www/themes/panthera/build');

/** Troca a cor pelo papel: laranja vira rosa e o azul-petróleo do fundo vira preto neutro. Verde, amarelo e vermelho ficam. */
function trocar(r, g, b) {
    const max = Math.max(r, g, b), min = Math.min(r, g, b), luz = (max + min) / 2, cor = max - min;
    const matiz = cor === 0 ? 0 : max === r ? ((g - b) / cor + 6) % 6 * 60 : max === g ? ((b - r) / cor + 2) * 60 : ((r - g) / cor + 4) * 60;
    if (cor && matiz >= 200 && matiz <= 260 && max < 100) { const c = Math.round(max * 0.72); return [c, c, Math.min(255, c + 3)]; }
    if (cor > 60 && matiz >= 8 && matiz <= 24) { const f = luz / 106; return [214 * f, 51 * f, 154 * f].map((v) => Math.min(255, Math.round(v))); }
    if (cor && matiz >= 195 && matiz <= 235) { return [Math.min(255, max + 6), Math.round(min * 0.8 + 20), Math.round((max + min) / 2 + 10)]; }
    return null;
}
const hex = (c) => '#' + c.map((v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join('');

function converter(css) {
    return css
        .replace(/#([0-9a-f]{6}|[0-9a-f]{3})\b/gi, (tudo, h) => {
            const c = (h.length === 3 ? [...h].map((x) => x + x).join('') : h).match(/../g).map((x) => parseInt(x, 16));
            const n = trocar(...c);
            return n ? hex(n) : tudo;
        })
        .replace(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*(?:,\s*([\d.]+)\s*)?\)/gi, (tudo, r, g, b, a) => {
            const n = trocar(+r, +g, +b);
            if (!n) { return tudo; }
            return a === undefined ? hex(n) : `rgba(${n.join(', ')}, ${a})`;
        });
}

for (const nome of readdirSync(join(origem, 'css')).filter((n) => n.endsWith('.css'))) {
    let css = converter(readFileSync(join(origem, 'css', nome), 'utf8')).replaceAll('/ui/themes/opnsense-dark/', '/ui/themes/opnsense/');
    if (nome === 'main.css') { css += readFileSync(join(aqui, 'panthera.css'), 'utf8'); }
    writeFileSync(join(destino, 'css', nome), css);
}
writeFileSync(join(destino, 'images/caret.png'), readFileSync(join(origem, 'images/caret.png')));

const pantera = readFileSync(join(destino, 'images/favicon.png')).toString('base64');
const imagem = `<clipPath id="c"><circle cx="30" cy="30" r="28"/></clipPath><image href="data:image/png;base64,${pantera}" width="60" height="60" clip-path="url(#c)"/>`;
writeFileSync(join(destino, 'images/icon-logo.svg'), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 60 60"><circle cx="30" cy="30" r="29" fill="#0c0c0e" stroke="#ffb3e0"/>${imagem}</svg>\n`);
writeFileSync(join(destino, 'images/default-logo.svg'), `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 250 60"><circle cx="30" cy="30" r="29" fill="#0c0c0e" stroke="#ffb3e0"/>${imagem}<g font-family="'Segoe UI', Roboto, Helvetica, Arial, sans-serif" fill="#fff"><text x="70" y="37" font-size="21" font-weight="600">Panthera</text><text x="165" y="37" font-size="21" font-weight="300">NGFW</text></g></svg>\n`);
console.log('tema gerado');
