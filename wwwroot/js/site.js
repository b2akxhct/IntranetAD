// IntranetAD — comportements d'interface. Aucun script inline (CSP stricte).
(function () {
    'use strict';

    // 1) Confirmation avant les actions sensibles : <form data-confirm="Message ?">
    // 2) Anti double envoi : un formulaire envoyé une fois ne repart pas (double clic, Entrée répétée).
    //    Sinon le second envoi porte un jeton anti-CSRF périmé (ex. après la connexion) → erreur 400.
    document.addEventListener('submit', function (e) {
        var form = e.target;
        var message = form.getAttribute && form.getAttribute('data-confirm');
        if (message && !window.confirm(message)) {
            e.preventDefault();
            return;
        }
        if (form.getAttribute('data-submitting') === '1') {
            e.preventDefault();
            return;
        }
        form.setAttribute('data-submitting', '1');
        // Désactivation différée : le bouton cliqué est encore pris en compte dans l'envoi.
        setTimeout(function () {
            form.querySelectorAll('button[type="submit"]').forEach(function (b) { b.disabled = true; });
        }, 0);
    }, true);

    // Retour arrière (cache du navigateur) : réactiver les formulaires restés « en cours d'envoi ».
    window.addEventListener('pageshow', function () {
        document.querySelectorAll('form[data-submitting]').forEach(function (f) {
            f.removeAttribute('data-submitting');
            f.querySelectorAll('button[type="submit"]').forEach(function (b) { b.disabled = false; });
        });
    });

    // Afficher/masquer un bloc selon un champ :
    //   <select data-toggle-target="#id" data-toggle-when="valeur">
    //   <input type="checkbox" data-toggle-target="#id" data-toggle-when="checked|unchecked">
    function syncToggle(el) {
        var target = document.querySelector(el.getAttribute('data-toggle-target'));
        if (!target) return;
        var when = el.getAttribute('data-toggle-when');
        var show = el.type === 'checkbox'
            ? (when === 'unchecked' ? !el.checked : el.checked)
            : el.value === when;
        target.hidden = !show;
        // Bloc complémentaire, affiché quand la condition est fausse : data-toggle-else="#id"
        var other = el.getAttribute('data-toggle-else');
        if (other) {
            var alt = document.querySelector(other);
            if (alt) alt.hidden = show;
        }
    }

    document.addEventListener('change', function (e) {
        var el = e.target;
        if (el.hasAttribute('data-toggle-target')) syncToggle(el);
        // Case "tout sélectionner" : <input type="checkbox" data-select-all="sélecteur CSS">
        if (el.hasAttribute('data-select-all')) {
            document.querySelectorAll(el.getAttribute('data-select-all')).forEach(function (box) {
                box.checked = el.checked;
            });
        }
    });

    document.querySelectorAll('[data-toggle-target]').forEach(syncToggle);

    // Barre latérale repliable sur mobile
    var menuBtn = document.getElementById('menu-btn');
    function setNav(open) {
        document.body.classList.toggle('nav-open', open);
        if (menuBtn) menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    document.addEventListener('click', function (e) {
        if (e.target.closest('#menu-btn')) setNav(!document.body.classList.contains('nav-open'));
        else if (e.target.closest('#scrim')) setNav(false);
    });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') setNav(false);
    });
})();
