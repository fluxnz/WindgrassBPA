(function () {
    let dark = false;
    const cookieName = "WindgrassBPA-theme";
    try {
        const preference = document.cookie
            .split("; ")
            .find(cookie => cookie.startsWith(`${cookieName}=`));
        dark = preference?.slice(cookieName.length + 1) === "dark";
    } catch (error) {
        console.warn("Could not read the saved theme preference.", error);
    }

    function render() {
        document.documentElement.dataset.theme = dark ? "dark" : "light";
        const button = document.getElementById("theme-toggle");
        if (button) {
            button.setAttribute("aria-pressed", String(dark));
            button.textContent = dark ? "Light mode" : "Dark mode";
        }
    }

    render();
    document.addEventListener("DOMContentLoaded", function () {
        render();
        const navCookie = "WindgrassBPA-nav";
        function initializeNavigation() {
            let saved = {};
            try {
                const value = document.cookie.split("; ").find(cookie => cookie.startsWith(`${navCookie}=`));
                if (value) saved = JSON.parse(decodeURIComponent(value.slice(navCookie.length + 1)));
            } catch (error) {
                console.warn("Could not read the saved navigation preference.", error);
            }
            document.querySelectorAll("details[data-nav-group]").forEach(group => {
                if (group.dataset.navInitialized) return;
                group.dataset.navInitialized = "true";
                if (typeof saved[group.dataset.navGroup] === "boolean") group.open = saved[group.dataset.navGroup];
            });
        }
        initializeNavigation();
        new MutationObserver(initializeNavigation).observe(document.body, { childList: true, subtree: true });
        document.addEventListener("toggle", function (event) {
            const group = event.target;
            if (!(group instanceof HTMLDetailsElement) || !group.dataset.navGroup || !group.dataset.navInitialized) return;
            try {
                const value = document.cookie.split("; ").find(cookie => cookie.startsWith(`${navCookie}=`));
                const states = value ? JSON.parse(decodeURIComponent(value.slice(navCookie.length + 1))) : {};
                states[group.dataset.navGroup] = group.open;
                const secure = location.protocol === "https:" ? "; Secure" : "";
                document.cookie = `${navCookie}=${encodeURIComponent(JSON.stringify(states))}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
            } catch (error) {
                console.warn("Could not save the navigation preference.", error);
            }
        }, true);
        document.addEventListener("click", function (event) {
            if (!(event.target instanceof Element) || !event.target.closest("#theme-toggle")) return;
            dark = !dark;
            render();
            try {
                const secure = location.protocol === "https:" ? "; Secure" : "";
                document.cookie = `${cookieName}=${dark ? "dark" : "light"}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
            } catch (error) {
                console.warn("Could not save the theme preference.", error);
            }
        });
    });
})();
