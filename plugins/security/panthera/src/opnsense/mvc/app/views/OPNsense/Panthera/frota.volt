<link rel="stylesheet" href="{{ cache_safe("/ui/css/panthera.css") }}">
<script src="{{ cache_safe("/ui/js/panthera/panthera.js") }}"></script>
<div id="panthera" class="pn" data-pagina="frota"></div>
<div class="content-box pn-grade">
    <h2 class="pn-titulo">Firewalls acompanhados</h2>
    <p>Cada um precisa ter o Panthera instalado e uma chave de API. <button class="btn btn-xs btn-default" id="pn-impressao">Ler impressão digital</button></p>
    {{ partial('layout_partials/base_bootgrid_table', gradeFirewall) }}
</div>
{{ partial('layout_partials/base_dialog', ['fields': formFirewall, 'id': gradeFirewall['edit_dialog_id'], 'label': 'Firewall']) }}
<script>
$(function () {
    $("#{{ gradeFirewall['table_id'] }}").UIBootgrid({
        search: '/api/panthera/ajustes/search_firewall/',
        get: '/api/panthera/ajustes/get_firewall/',
        set: '/api/panthera/ajustes/set_firewall/',
        add: '/api/panthera/ajustes/add_firewall/',
        del: '/api/panthera/ajustes/del_firewall/',
        toggle: '/api/panthera/ajustes/toggle_firewall/'
    });
});
</script>
