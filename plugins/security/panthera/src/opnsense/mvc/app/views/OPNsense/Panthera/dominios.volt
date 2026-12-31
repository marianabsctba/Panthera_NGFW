<link rel="stylesheet" href="{{ cache_safe("/ui/css/panthera.css") }}">
<div class="content-box pn-grade">
    <h2 class="pn-titulo">Cada domínio funciona como uma rede à parte</h2>
    <p>Um domínio não alcança os outros nem as redes fora dele, a não ser o que você liberar. As regras de aplicativos podem valer para um domínio só.</p>
    {{ partial('layout_partials/base_bootgrid_table', gradeDominio) }}
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/panthera/servico/reconfigure'}) }}
{{ partial('layout_partials/base_dialog', ['fields': formDominio, 'id': gradeDominio['edit_dialog_id'], 'label': 'Domínio virtual']) }}
<script>
$(function () {
    $("#{{ gradeDominio['table_id'] }}").UIBootgrid({
        search: '/api/panthera/ajustes/search_dominio/',
        get: '/api/panthera/ajustes/get_dominio/',
        set: '/api/panthera/ajustes/set_dominio/',
        add: '/api/panthera/ajustes/add_dominio/',
        del: '/api/panthera/ajustes/del_dominio/',
        toggle: '/api/panthera/ajustes/toggle_dominio/'
    });
    $('#reconfigureAct').SimpleActionButton();
});
</script>
