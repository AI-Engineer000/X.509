(() => {
    const groups = Array.from(document.querySelectorAll(".nav-group"));
    const hoverNavigation = window.matchMedia(
        "(hover: hover) and (pointer: fine)"
    );
    let keyboardNavigation = false;
    let suppressFocusOpen = false;

    function openGroup(group) {
        const toggle = group.querySelector(".nav-dropdown-toggle");
        const menu = group.querySelector(".dropdown-menu");
        if (!toggle || !menu) return;

        window.clearTimeout(group.closeTimer);
        const alreadyOpen = group.classList.contains("is-open");
        menu.hidden = false;
        toggle.setAttribute("aria-expanded", "true");
        if (!alreadyOpen) {
            window.requestAnimationFrame(() => {
                if (toggle.getAttribute("aria-expanded") === "true") {
                    group.classList.add("is-open");
                }
            });
        }
    }

    function closeGroup(group) {
        const toggle = group.querySelector(".nav-dropdown-toggle");
        const menu = group.querySelector(".dropdown-menu");
        if (!toggle || !menu) return;

        group.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
        window.clearTimeout(group.closeTimer);
        group.closeTimer = window.setTimeout(() => {
            if (!group.classList.contains("is-open")) {
                menu.hidden = true;
            }
        }, 150);
    }

    groups.forEach((group) => {
        const toggle = group.querySelector(".nav-dropdown-toggle");

        group.addEventListener("pointerenter", (event) => {
            if (hoverNavigation.matches && event.pointerType !== "touch") {
                openGroup(group);
            }
        });

        group.addEventListener("pointerleave", () => {
            if (
                hoverNavigation.matches &&
                !group.contains(document.activeElement)
            ) {
                closeGroup(group);
            }
        });

        group.addEventListener("focusin", () => {
            if (keyboardNavigation && !suppressFocusOpen) openGroup(group);
        });
        group.addEventListener("focusout", (event) => {
            if (
                !group.contains(event.relatedTarget) &&
                !(hoverNavigation.matches && group.matches(":hover"))
            ) {
                closeGroup(group);
            }
        });

        toggle.addEventListener("click", () => {
            if (hoverNavigation.matches) {
                openGroup(group);
            } else if (toggle.getAttribute("aria-expanded") === "true") {
                closeGroup(group);
            } else {
                groups.forEach(closeGroup);
                openGroup(group);
            }
        });
    });

    document.addEventListener("keydown", (event) => {
        keyboardNavigation = true;
        if (event.key !== "Escape") return;

        const openGroupElement = groups.find((group) =>
            group.classList.contains("is-open")
        );
        if (!openGroupElement) return;

        closeGroup(openGroupElement);
        suppressFocusOpen = true;
        openGroupElement.querySelector(".nav-dropdown-toggle").focus();
        suppressFocusOpen = false;
    });

    document.addEventListener("pointerdown", () => {
        keyboardNavigation = false;
    });

    document.addEventListener("click", (event) => {
        groups.forEach((group) => {
            if (!group.contains(event.target)) {
                closeGroup(group);
            }
        });
    });
})();
