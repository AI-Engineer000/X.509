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

    function fallbackCopy(value) {
        const input = document.createElement("textarea");
        input.value = value;
        input.setAttribute("readonly", "");
        input.style.position = "fixed";
        input.style.left = "-9999px";
        try {
            document.body.append(input);
            input.select();
            return document.execCommand("copy");
        } catch {
            return false;
        } finally {
            input.remove();
        }
    }

    function showCopyResult(button, label) {
        button.textContent = label;
        window.setTimeout(() => {
            button.textContent = button.dataset.originalLabel;
        }, 1400);
    }

    document.addEventListener("click", async (event) => {
        const target = event.target instanceof Element
            ? event.target.closest("[data-copy-value], [data-copy-target]")
            : null;
        if (!target) return;

        const button = target;
        const value = button.dataset.copyValue
            ?? document.querySelector(button.dataset.copyTarget)?.textContent;
        if (value === undefined || value === null) {
            button.textContent = "Copy unavailable";
            return;
        }
        const originalLabel = button.dataset.originalLabel || button.textContent;
        button.dataset.originalLabel = originalLabel;

        let copied = false;
        if (navigator.clipboard && navigator.clipboard.writeText) {
            try {
                await navigator.clipboard.writeText(value);
                copied = true;
            } catch {
                copied = false;
            }
        }
        if (!copied) copied = fallbackCopy(value);

        showCopyResult(button, copied ? "Copied" : "Copy failed");
    });

    document.addEventListener("change", (event) => {
        if (
            event.target instanceof HTMLInputElement &&
            event.target.type === "file"
        ) {
            const zone = event.target.closest(".file-dropzone");
            const fileName = zone?.querySelector(".file-dropzone-name");
            if (fileName) {
                fileName.textContent = event.target.files?.[0]?.name
                    || zone.dataset.defaultName
                    || "Drop a certificate here or browse";
            }
        }

        if (!(event.target instanceof HTMLSelectElement)) return;
        const selected = event.target.closest("[data-exclusive-choice]");
        if (!selected || !event.target.value) return;

        const form = event.target.closest("form");
        form?.querySelectorAll("[data-exclusive-choice] select").forEach((choice) => {
            if (choice !== event.target) choice.value = "";
        });
    });

    function fileDropzoneFromEvent(event) {
        return event.target instanceof Element
            ? event.target.closest(".file-dropzone")
            : null;
    }

    document.addEventListener("dragover", (event) => {
        const zone = fileDropzoneFromEvent(event);
        if (!zone) return;
        event.preventDefault();
        zone.classList.add("is-dragging");
    });

    document.addEventListener("dragleave", (event) => {
        const zone = fileDropzoneFromEvent(event);
        if (zone && !zone.contains(event.relatedTarget)) {
            zone.classList.remove("is-dragging");
        }
    });

    document.addEventListener("drop", (event) => {
        const zone = fileDropzoneFromEvent(event);
        if (!zone) return;
        event.preventDefault();
        zone.classList.remove("is-dragging");
        const input = zone.querySelector('input[type="file"]');
        const files = event.dataTransfer?.files;
        if (!input || !files?.length) return;
        input.files = files;
        input.dispatchEvent(new Event("change", { bubbles: true }));
    });

    document.addEventListener("click", (event) => {
        groups.forEach((group) => {
            if (!group.contains(event.target)) {
                closeGroup(group);
            }
        });
    });
})();
