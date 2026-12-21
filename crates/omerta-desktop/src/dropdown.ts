// Themed replacement for native <select> popups, which WebView2 draws with the
// operating system style. The hidden <select> stays the source of truth: reads,
// writes and "change" listeners elsewhere keep working unchanged.

const valueDescriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")!;

let openMenu: { close: () => void } | null = null;

export function enhanceSelects(root: ParentNode = document): void {
  root.querySelectorAll<HTMLSelectElement>("select:not([data-enhanced])").forEach(enhance);
}

function enhance(select: HTMLSelectElement): void {
  select.dataset.enhanced = "true";
  select.classList.add("native-select");
  select.tabIndex = -1;

  const wrapper = document.createElement("div");
  wrapper.className = "dropdown";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "dropdown-button";
  button.setAttribute("aria-haspopup", "listbox");
  button.setAttribute("aria-expanded", "false");
  const label = document.createElement("span");
  label.className = "dropdown-label";
  const chevron = document.createElement("span");
  chevron.className = "dropdown-chevron";
  chevron.setAttribute("aria-hidden", "true");
  button.append(label, chevron);
  const menu = document.createElement("ul");
  menu.className = "dropdown-menu hidden";
  menu.setAttribute("role", "listbox");
  wrapper.append(button, menu);
  select.after(wrapper);

  let activeIndex = -1;

  const sync = () => {
    const current = select.selectedOptions[0];
    label.textContent = current ? current.textContent : (select.getAttribute("placeholder") ?? "");
    label.classList.toggle("placeholder", !current);
    button.disabled = select.disabled || select.options.length === 0;
  };

  const highlight = (index: number) => {
    activeIndex = index;
    [...menu.children].forEach((item, i) => item.classList.toggle("active", i === index));
    (menu.children[index] as HTMLElement | undefined)?.scrollIntoView({ block: "nearest" });
  };

  const close = () => {
    if (menu.classList.contains("hidden")) return;
    menu.classList.add("hidden");
    wrapper.classList.remove("open", "upward");
    button.setAttribute("aria-expanded", "false");
    if (openMenu?.close === close) openMenu = null;
  };

  const choose = (index: number) => {
    if (index < 0 || index >= select.options.length) return;
    const changed = select.selectedIndex !== index;
    select.selectedIndex = index;
    sync();
    close();
    button.focus();
    if (changed) select.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const open = () => {
    if (button.disabled) return;
    openMenu?.close();
    menu.replaceChildren();
    [...select.options].forEach((option, index) => {
      const item = document.createElement("li");
      item.setAttribute("role", "option");
      item.textContent = option.textContent;
      if (index === select.selectedIndex) {
        item.classList.add("selected");
        item.setAttribute("aria-selected", "true");
      }
      item.addEventListener("click", () => choose(index));
      item.addEventListener("mousemove", () => {
        if (activeIndex !== index) highlight(index);
      });
      menu.append(item);
    });
    menu.classList.remove("hidden");
    wrapper.classList.add("open");
    const rect = button.getBoundingClientRect();
    const below = window.innerHeight - rect.bottom;
    wrapper.classList.toggle("upward", below < Math.min(menu.scrollHeight, 260) + 12 && rect.top > below);
    button.setAttribute("aria-expanded", "true");
    highlight(Math.max(select.selectedIndex, 0));
    openMenu = { close };
  };

  button.addEventListener("click", (event) => {
    event.preventDefault();
    if (menu.classList.contains("hidden")) open();
    else close();
  });

  button.addEventListener("keydown", (event) => {
    const isOpen = !menu.classList.contains("hidden");
    const count = select.options.length;
    switch (event.key) {
      case "ArrowDown":
      case "ArrowUp": {
        event.preventDefault();
        const step = event.key === "ArrowDown" ? 1 : -1;
        if (!isOpen) {
          open();
          return;
        }
        highlight(Math.min(Math.max(activeIndex + step, 0), count - 1));
        break;
      }
      case "Home":
      case "End":
        if (isOpen) {
          event.preventDefault();
          highlight(event.key === "Home" ? 0 : count - 1);
        }
        break;
      case "Enter":
      case " ":
        event.preventDefault();
        if (isOpen) choose(activeIndex);
        else open();
        break;
      case "Escape":
        if (isOpen) {
          event.preventDefault();
          close();
        }
        break;
      case "Tab":
        close();
        break;
    }
  });

  // Keep focus on the button while the menu is used with the mouse.
  menu.addEventListener("mousedown", (event) => event.preventDefault());
  button.addEventListener("blur", () => close());
  select.addEventListener("change", sync);

  // Programmatic writes to select.value do not fire events: keep the label in step.
  Object.defineProperty(select, "value", {
    configurable: true,
    get: () => valueDescriptor.get!.call(select),
    set: (newValue: string) => {
      valueDescriptor.set!.call(select, newValue);
      sync();
    },
  });

  // Options are rebuilt (key lists) and retranslated (language switch).
  new MutationObserver(sync).observe(select, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: ["disabled", "placeholder"],
  });

  sync();
}

document.addEventListener("mousedown", (event) => {
  if (openMenu && !(event.target as Element).closest?.(".dropdown.open")) openMenu.close();
});
window.addEventListener("resize", () => openMenu?.close());
window.addEventListener("blur", () => openMenu?.close());
