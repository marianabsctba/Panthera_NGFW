<link rel="stylesheet" href="{{ cache_safe("/ui/css/panthera.css") }}">
<script src="{{ cache_safe("/ui/js/panthera/panthera.js") }}"></script>
<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#geral">Geral</a></li>
    <li><a data-toggle="tab" href="#miragem">Miragem</a></li>
    <li><a data-toggle="tab" href="#malware">Antimalware</a></li>
    <li><a data-toggle="tab" href="#limpeza">Limpeza de documentos</a></li>
    <li><a data-toggle="tab" href="#senha">Senha da empresa</a></li>
    <li><a data-toggle="tab" href="#login">Login do Windows</a></li>
    <li><a data-toggle="tab" href="#dlp">Dados pessoais</a></li>
    <li><a data-toggle="tab" href="#inteligencia">Listas de ameaças</a></li>
    <li><a data-toggle="tab" href="#avisos">Avisos e relatório</a></li>
    <li><a data-toggle="tab" href="#assistente">Assistente</a></li>
    <li><a data-toggle="tab" href="#silencios">Avisos silenciados</a></li>
</ul>
<div class="tab-content content-box">
    <div id="geral" class="tab-pane fade in active">{{ partial('layout_partials/base_form', ['fields': form_geral, 'id': 'frm_geral']) }}</div>
    <div id="miragem" class="tab-pane fade in">{{ partial('layout_partials/base_form', ['fields': form_miragem, 'id': 'frm_miragem']) }}</div>
    <div id="malware" class="tab-pane fade in">{{ partial('layout_partials/base_form', ['fields': form_malware, 'id': 'frm_malware']) }}</div>
    <div id="limpeza" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': form_limpeza, 'id': 'frm_limpeza']) }}
        <div class="pn pn-dentro" id="pn-limpeza"></div>
    </div>
    <div id="senha" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': form_senha, 'id': 'frm_senha']) }}
        <div class="pn pn-dentro" id="pn-senha"></div>
    </div>
    <div id="login" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': form_login, 'id': 'frm_login']) }}
        <div class="pn pn-dentro" id="pn-login"></div>
    </div>
    <div id="dlp" class="tab-pane fade in">{{ partial('layout_partials/base_form', ['fields': form_dlp, 'id': 'frm_dlp']) }}</div>
    <div id="inteligencia" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': form_inteligencia, 'id': 'frm_inteligencia']) }}
        {{ partial('layout_partials/base_bootgrid_table', gradeFonte) }}
        <div id="panthera" class="pn pn-dentro" data-pagina="fontes"></div>
    </div>
    <div id="avisos" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': form_avisos, 'id': 'frm_avisos']) }}
        <div class="pn pn-dentro" id="pn-avisos"></div>
    </div>
    <div id="assistente" class="tab-pane fade in">{{ partial('layout_partials/base_form', ['fields': form_assistente, 'id': 'frm_assistente']) }}</div>
    <div id="silencios" class="tab-pane fade in"><div class="pn pn-dentro" id="pn-silencios"></div></div>
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/panthera/servico/reconfigure'}) }}
{{ partial('layout_partials/base_dialog', ['fields': formFonte, 'id': gradeFonte['edit_dialog_id'], 'label': 'Lista de ameaças']) }}
<script>
$(function () {
    const partes = ['geral', 'miragem', 'malware', 'limpeza', 'senha', 'login', 'dlp', 'inteligencia', 'avisos', 'assistente'];
    const mapa = {};
    partes.forEach(function (p) { mapa['frm_' + p] = '/api/panthera/ajustes/get'; });
    mapDataToFormUI(mapa).done(function () {
        formatTokenizersUI();
        $('.selectpicker').selectpicker('refresh');
    });
    $('#reconfigureAct').SimpleActionButton({
        onPreAction: function () {
            const fim = new $.Deferred();
            /* grava uma aba por vez: duas gravações juntas disputariam o config.xml */
            (function proxima(i) {
                if (i === partes.length) { fim.resolve(); return; }
                saveFormToEndpoint('/api/panthera/ajustes/set', 'frm_' + partes[i], function () { proxima(i + 1); }, false, function () { fim.reject(); });
            })(0);
            return fim;
        }
    });
    const abrir = function () {
        const aba = window.location.hash || '#geral';
        $('#maintabs a[href="' + aba + '"]').tab('show');
    };
    let grade = false;
    $('#maintabs a').on('shown.bs.tab', function (e) {
        history.replaceState(null, null, e.target.hash);
        if (e.target.hash === '#inteligencia' && !grade) {
            grade = true;
            $("#{{ gradeFonte['table_id'] }}").UIBootgrid({
                search: '/api/panthera/ajustes/search_fonte/',
                get: '/api/panthera/ajustes/get_fonte/',
                set: '/api/panthera/ajustes/set_fonte/',
                add: '/api/panthera/ajustes/add_fonte/',
                del: '/api/panthera/ajustes/del_fonte/',
                toggle: '/api/panthera/ajustes/toggle_fonte/'
            });
        }
    });
    $(window).on('hashchange', abrir);
    abrir();
});
</script>
