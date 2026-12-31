<link rel="stylesheet" href="{{ cache_safe("/ui/css/panthera.css") }}">
<script src="{{ cache_safe("/ui/js/panthera/panthera.js") }}"></script>
<div id="panthera" class="pn" data-pagina="aplicativos"></div>
<div class="content-box pn-grade">
    <h2 class="pn-titulo">Regras de aplicativos</h2>
    <p class="pn">Depois de aplicar, a mudança vale em cerca de um minuto.</p>
    {{ partial('layout_partials/base_bootgrid_table', gradePolitica) }}
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/panthera/servico/reconfigure'}) }}
{{ partial('layout_partials/base_dialog', ['fields': formPolitica, 'id': gradePolitica['edit_dialog_id'], 'label': 'Regra de aplicativos']) }}
<script>
$(function () {
    $("#{{ gradePolitica['table_id'] }}").UIBootgrid({
        search: '/api/panthera/ajustes/search_politica/',
        get: '/api/panthera/ajustes/get_politica/',
        set: '/api/panthera/ajustes/set_politica/',
        add: '/api/panthera/ajustes/add_politica/',
        del: '/api/panthera/ajustes/del_politica/',
        toggle: '/api/panthera/ajustes/toggle_politica/'
    });
    $('#reconfigureAct').SimpleActionButton();
});
</script>
