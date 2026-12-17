import { Check, ChevronDown, type LucideIcon } from "lucide-react";
import {
  createContext,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ComponentProps,
  type CSSProperties,
  type ReactNode,
  type RefObject,
} from "react";
import { createPortal } from "react-dom";

export const cx = (...parts: (string | false | null | undefined)[]) =>
  parts.filter(Boolean).join(" ");

const VARIANTS = {
  primary: "bg-accent text-on-accent font-semibold hover:brightness-110",
  default: "bg-raised text-text hover:bg-line",
  ghost: "text-muted hover:bg-raised hover:text-text",
  danger: "bg-danger text-on-danger font-semibold hover:brightness-110",
  quiet_danger: "text-prod hover:bg-prod-soft",
} as const;

interface ButtonProps extends ComponentProps<"button"> {
  variant?: keyof typeof VARIANTS;
  size?: "sm" | "md" | "lg";
  icon?: LucideIcon;
}

const SIZES = {
  sm: "h-7 px-2.5 text-sm gap-1.5",
  md: "h-8 px-3 gap-2",
  lg: "h-10 px-5 text-lg gap-2",
};

export function Button({
  variant = "default",
  size = "md",
  icon: Icon,
  className,
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      type="button"
      className={cx(
        "inline-flex shrink-0 items-center justify-center whitespace-nowrap rounded-md transition-[background-color,filter,color] duration-100 disabled:pointer-events-none disabled:opacity-45",
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...rest}
    >
      {Icon && (
        <Icon className={size === "lg" ? "size-5" : "size-4"} aria-hidden />
      )}
      {children}
    </button>
  );
}

interface IconButtonProps extends ComponentProps<"button"> {
  icon: LucideIcon;
  label: string;
  active?: boolean;
}

export function IconButton({
  icon: Icon,
  label,
  active,
  className,
  ...rest
}: IconButtonProps) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={cx(
        "inline-flex size-8 shrink-0 items-center justify-center rounded-md transition-colors duration-100 hover:bg-raised hover:text-text disabled:pointer-events-none disabled:opacity-45",
        active ? "text-accent" : "text-muted",
        className,
      )}
      {...rest}
    >
      <Icon className="size-4" aria-hidden />
    </button>
  );
}

/** Подпись Field относится только к полю ввода, а не к кнопкам и шкале рядом с ним. */
const FieldContext = createContext<{
  id: string;
  "aria-describedby"?: string;
} | null>(null);

export const inputClass =
  "h-8 w-full min-w-0 rounded-md border border-line bg-bg px-2.5 text-text transition-colors duration-100 hover:border-edge focus-visible:border-accent focus-visible:outline-1 focus-visible:outline-offset-0 disabled:opacity-60";

interface InputProps extends ComponentProps<"input"> {
  mono?: boolean;
  /** Подсказки под полем; список свой, не системный. */
  options?: string[];
}

export function Input({ mono, options, className, ...rest }: InputProps) {
  const field = useContext(FieldContext);
  if (options)
    return (
      <SuggestInput
        mono={mono}
        options={options}
        className={className}
        {...rest}
      />
    );
  return (
    <input
      {...field}
      spellCheck={false}
      autoComplete="off"
      className={cx(inputClass, mono && "font-mono text-sm", className)}
      {...rest}
    />
  );
}

export function Textarea({
  mono,
  className,
  ...rest
}: ComponentProps<"textarea"> & { mono?: boolean }) {
  const field = useContext(FieldContext);
  return (
    <textarea
      {...field}
      spellCheck={false}
      className={cx(
        inputClass,
        "h-auto min-h-20 resize-y py-1.5 leading-normal",
        mono && "font-mono text-sm",
        className,
      )}
      {...rest}
    />
  );
}

const PANEL_MAX = 288;

/** Ставит выпадающую панель под полем, а если снизу тесно, то над ним. Следит за прокруткой и размером окна. */
function usePanelPlace(
  anchor: RefObject<HTMLElement | null>,
  panel: RefObject<HTMLElement | null>,
  open: boolean,
) {
  const [place, setPlace] = useState<CSSProperties>({ visibility: "hidden" });
  useLayoutEffect(() => {
    if (!open) return setPlace({ visibility: "hidden" });
    const update = () => {
      const box = anchor.current?.getBoundingClientRect();
      const list = panel.current;
      if (!box || !list) return;
      const below = innerHeight - box.bottom - 8;
      const above = box.top - 8;
      const up =
        Math.min(list.scrollHeight, PANEL_MAX) > below && above > below;
      const width = Math.max(box.width, list.offsetWidth);
      setPlace({
        left: Math.max(8, Math.min(box.left, innerWidth - width - 8)),
        ...(up
          ? { bottom: innerHeight - box.top + 4 }
          : { top: box.bottom + 4 }),
        minWidth: box.width,
        maxWidth: Math.max(box.width, 360),
        maxHeight: Math.max(96, Math.min(PANEL_MAX, (up ? above : below) - 4)),
      });
    };
    update();
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
    };
  }, [open, anchor, panel]);
  return place;
}

/** Закрывает панель по щелчку мимо неё и поля, по Esc (раньше окна-диалога) и при уходе из окна. */
function useDismiss(
  open: boolean,
  inside: RefObject<HTMLElement | null>[],
  close: () => void,
) {
  const latest = useRef({ inside, close });
  useEffect(() => {
    latest.current = { inside, close };
  });
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => {
      if (
        !latest.current.inside.some((r) =>
          r.current?.contains(e.target as Node),
        )
      )
        latest.current.close();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
      }
      if (e.key === "Escape" || e.key === "Tab") latest.current.close();
    };
    const blur = () => latest.current.close();
    window.addEventListener("pointerdown", away, true);
    window.addEventListener("keydown", key, true);
    window.addEventListener("blur", blur);
    return () => {
      window.removeEventListener("pointerdown", away, true);
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("blur", blur);
    };
  }, [open]);
}

interface ListPanelProps {
  id: string;
  panel: RefObject<HTMLDivElement | null>;
  place: CSSProperties;
  items: { key: string; label: string; selected?: boolean }[];
  active: number;
  onActive: (index: number) => void;
  onPick: (index: number) => void;
  mono?: boolean;
}

function ListPanel({
  id,
  panel,
  place,
  items,
  active,
  onActive,
  onPick,
  mono,
}: ListPanelProps) {
  useEffect(() => {
    document
      .getElementById(`${id}-${active}`)
      ?.scrollIntoView?.({ block: "nearest" });
  }, [id, active]);
  return createPortal(
    <div
      ref={panel}
      id={id}
      role="listbox"
      style={place}
      // Фокус остаётся в поле: так работают и клавиши, и ловушка фокуса диалога.
      onMouseDown={(e) => e.preventDefault()}
      className="fixed z-60 animate-in overflow-y-auto overscroll-contain rounded-lg border border-line bg-surface p-1 shadow-(--shadow)"
    >
      {items.map((item, i) => (
        <div
          key={item.key}
          id={`${id}-${i}`}
          role="option"
          aria-selected={item.selected ?? i === active}
          onMouseMove={() => i !== active && onActive(i)}
          onClick={() => onPick(i)}
          className={cx(
            "flex min-h-8 cursor-default items-center gap-2 rounded-sm px-2.5 py-1 transition-colors duration-75",
            i === active ? "bg-raised text-text" : "text-muted",
            mono && "font-mono text-sm",
          )}
        >
          {item.selected !== undefined && (
            <Check
              className={cx(
                "size-4 shrink-0 text-accent",
                !item.selected && "invisible",
              )}
              aria-hidden
            />
          )}
          <span className="min-w-0 break-words">{item.label}</span>
        </div>
      ))}
    </div>,
    document.body,
  );
}

/** Поиск по первым буквам, как в системном списке: набранное за 0,7 с складывается. */
function useTypeahead(labels: string[]) {
  const typed = useRef({ text: "", at: 0 });
  return (key: string, from: number) => {
    const now = Date.now();
    const text =
      (now - typed.current.at < 700 ? typed.current.text : "") +
      key.toLowerCase();
    typed.current = { text, at: now };
    const start = text.length > 1 ? from : from + 1;
    for (let step = 0; step < labels.length; step++) {
      const i = (start + step) % labels.length;
      if (labels[i]?.toLowerCase().startsWith(text)) return i;
    }
    return -1;
  };
}

export interface Option<T extends string> {
  value: T;
  label: string;
}

interface SelectProps<T extends string> extends Omit<
  ComponentProps<"button">,
  "onChange" | "value" | "children"
> {
  value: T;
  options: Option<T>[];
  onValue: (value: T) => void;
}

/** Выпадающий список в стиле приложения; клавиатура как у системного: стрелки, Home, End, Enter, Esc, буквы. */
export function Select<T extends string>({
  value,
  options,
  onValue,
  className,
  disabled,
  ...rest
}: SelectProps<T>) {
  const field = useContext(FieldContext);
  const listId = useId();
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const at = options.findIndex((o) => o.value === value);
  const place = usePanelPlace(button, panel, open);
  const typeahead = useTypeahead(options.map((o) => o.label));
  useDismiss(open, [button, panel], () => setOpen(false));

  const show = (index = Math.max(0, at)) => {
    setActive(index);
    setOpen(true);
  };
  const pick = (index: number) => {
    const option = options[index];
    setOpen(false);
    if (option && option.value !== value) onValue(option.value);
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    const last = options.length - 1;
    if (!open) {
      if (
        e.key === "ArrowDown" ||
        e.key === "ArrowUp" ||
        e.key === "Enter" ||
        e.key === " "
      ) {
        e.preventDefault();
        show();
      } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const found = typeahead(e.key, Math.max(0, at));
        if (found >= 0) pick(found);
      }
      return;
    }
    const next = {
      ArrowDown: Math.min(last, active + 1),
      ArrowUp: Math.max(0, active - 1),
      Home: 0,
      End: last,
      PageDown: Math.min(last, active + 8),
      PageUp: Math.max(0, active - 8),
    }[e.key];
    if (next !== undefined) {
      e.preventDefault();
      setActive(next);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      pick(active);
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const found = typeahead(e.key, active);
      if (found >= 0) setActive(found);
    }
  };

  return (
    <>
      <button
        ref={button}
        type="button"
        {...field}
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={open ? `${listId}-${active}` : undefined}
        data-value={value}
        disabled={disabled}
        onClick={() => (open ? setOpen(false) : show())}
        onKeyDown={onKeyDown}
        // Пробел нажимает кнопку при отпускании; без этого список открылся бы снова.
        onKeyUp={(e) => e.key === " " && e.preventDefault()}
        className={cx(
          inputClass,
          "flex items-center gap-2 bg-surface pr-2 text-left",
          open && "border-accent",
          className,
        )}
        {...rest}
      >
        <span className="min-w-0 flex-1 truncate">
          {options[at]?.label ?? ""}
        </span>
        <ChevronDown
          className={cx(
            "size-4 shrink-0 text-faint transition-transform duration-150",
            open && "rotate-180 text-text",
          )}
          aria-hidden
        />
      </button>
      {open && (
        <ListPanel
          id={listId}
          panel={panel}
          place={place}
          items={options.map((o, i) => ({
            key: o.value,
            label: o.label,
            selected: i === at,
          }))}
          active={active}
          onActive={setActive}
          onPick={pick}
        />
      )}
    </>
  );
}

/** Поле ввода со своими подсказками вместо системного datalist. */
function SuggestInput({
  mono,
  options,
  className,
  onKeyDown,
  onFocus,
  onBlur,
  ...rest
}: InputProps & { options: string[] }) {
  const field = useContext(FieldContext);
  const listId = useId();
  const input = useRef<HTMLInputElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const typed = String(rest.value ?? input.current?.value ?? "")
    .trim()
    .toLowerCase();
  const shown = options
    .filter((o) => o.toLowerCase() !== typed && o.toLowerCase().includes(typed))
    .slice(0, 50);
  const visible = open && shown.length > 0;
  const place = usePanelPlace(input, panel, visible);
  useDismiss(visible, [input, panel], () => setOpen(false));

  const pick = (index: number) => {
    const el = input.current;
    const option = shown[index];
    if (!el || option === undefined) return;
    // Значение ставится как при вводе с клавиатуры, чтобы сработал onChange владельца поля.
    Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    )?.set?.call(el, option);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    setOpen(false);
    setActive(-1);
  };

  return (
    <>
      <input
        ref={input}
        {...field}
        spellCheck={false}
        autoComplete="off"
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={visible}
        aria-controls={visible ? listId : undefined}
        aria-activedescendant={
          visible && active >= 0 ? `${listId}-${active}` : undefined
        }
        className={cx(inputClass, mono && "font-mono text-sm", className)}
        {...rest}
        onInput={(e) => {
          setOpen(true);
          setActive(-1);
          rest.onInput?.(e);
        }}
        onFocus={(e) => {
          setOpen(true);
          onFocus?.(e);
        }}
        onBlur={(e) => {
          setOpen(false);
          onBlur?.(e);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            if (!visible) return setOpen(true);
            const last = shown.length - 1;
            setActive(
              e.key === "ArrowDown"
                ? active >= last
                  ? 0
                  : active + 1
                : active <= 0
                  ? last
                  : active - 1,
            );
            return;
          }
          if (e.key === "Enter" && visible && active >= 0) {
            e.preventDefault();
            pick(active);
            return;
          }
          onKeyDown?.(e);
        }}
      />
      {visible && (
        <ListPanel
          id={listId}
          panel={panel}
          place={place}
          items={shown.map((o) => ({ key: o, label: o }))}
          active={active}
          onActive={setActive}
          onPick={pick}
          mono={mono}
        />
      )}
    </>
  );
}

interface FieldProps {
  label: string;
  hint?: ReactNode;
  error?: string;
  className?: string;
  children: ReactNode;
}

export function Field({ label, hint, error, className, children }: FieldProps) {
  const id = useId();
  const noteId = `${id}-note`;
  return (
    <div className={cx("min-w-0", className)}>
      <label htmlFor={id} className="mb-1 block text-sm text-muted">
        {label}
      </label>
      <FieldContext
        value={{ id, ...((hint || error) && { "aria-describedby": noteId }) }}
      >
        {children}
      </FieldContext>
      <div id={noteId}>
        {hint && <span className="mt-1 block text-xs text-faint">{hint}</span>}
        {error && (
          <span role="alert" className="mt-1 block text-sm text-prod">
            {error}
          </span>
        )}
      </div>
    </div>
  );
}

interface ToggleProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  hint?: string;
  disabled?: boolean;
}

export function Toggle({
  checked,
  onChange,
  label,
  hint,
  disabled,
}: ToggleProps) {
  const id = useId();
  return (
    <div className="flex items-start justify-between gap-6">
      <div className="min-w-0">
        <div id={id}>{label}</div>
        {hint && <div className="mt-0.5 text-sm text-faint">{hint}</div>}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-labelledby={id}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={cx(
          "relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors duration-150 disabled:opacity-45",
          checked ? "border-accent bg-accent" : "border-edge bg-raised",
        )}
      >
        <span
          className={cx(
            "absolute left-0.5 top-1/2 size-3.5 -translate-y-1/2 rounded-full transition-transform duration-150",
            checked ? "translate-x-4 bg-on-accent" : "bg-muted",
          )}
        />
      </button>
    </div>
  );
}

interface CheckboxProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  hint?: string;
  disabled?: boolean;
}

export function Checkbox({
  checked,
  onChange,
  label,
  hint,
  disabled,
}: CheckboxProps) {
  return (
    <label
      className={cx(
        "flex cursor-default items-start gap-2.5",
        disabled && "opacity-50",
      )}
    >
      <span className="relative mt-0.5 inline-flex size-4 shrink-0">
        <input
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(e) => onChange(e.target.checked)}
          className="peer size-4 appearance-none rounded-[4px] border border-edge bg-bg transition-colors duration-100 checked:border-accent checked:bg-accent hover:border-muted checked:hover:brightness-110"
        />
        <Check
          className="pointer-events-none absolute inset-0 m-auto size-3 text-on-accent opacity-0 peer-checked:opacity-100"
          strokeWidth={3.2}
          aria-hidden
        />
      </span>
      <span className="min-w-0">
        <span className="block break-words">{label}</span>
        {hint && <span className="block text-sm text-faint">{hint}</span>}
      </span>
    </label>
  );
}

interface SegmentedProps<T extends string> {
  value: T;
  options: (Option<T> & { icon?: LucideIcon })[];
  onValue: (value: T) => void;
  label: string;
}

export function Segmented<T extends string>({
  value,
  options,
  onValue,
  label,
}: SegmentedProps<T>) {
  return (
    <div
      role="group"
      aria-label={label}
      className="inline-flex shrink-0 rounded-md border border-line bg-panel p-0.5"
    >
      {options.map(({ value: v, label: text, icon: Icon }) => (
        <button
          key={v}
          type="button"
          aria-pressed={v === value}
          aria-label={Icon ? text : undefined}
          title={Icon ? text : undefined}
          onClick={() => onValue(v)}
          className={cx(
            "inline-flex h-6.5 items-center justify-center rounded-sm px-2 text-sm transition-colors duration-100",
            v === value ? "bg-raised text-text" : "text-faint hover:text-text",
          )}
        >
          {Icon ? <Icon className="size-4" aria-hidden /> : text}
        </button>
      ))}
    </div>
  );
}

const NOTICE = {
  info: "border-line bg-raised text-muted",
  warn: "border-stage/40 bg-stage-soft text-text",
  danger: "border-prod/40 bg-prod-soft text-text",
  ok: "border-dev/40 bg-dev-soft text-text",
};

export function Notice({
  tone = "info",
  children,
  className,
}: {
  tone?: keyof typeof NOTICE;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      role={tone === "danger" ? "alert" : undefined}
      className={cx(
        "rounded-md border px-3 py-2 text-sm",
        NOTICE[tone],
        className,
      )}
    >
      {children}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="rounded-sm border border-line bg-raised px-1.5 py-px font-sans text-xs text-muted">
      {children}
    </kbd>
  );
}

export function Empty({
  icon: Icon,
  title,
  text,
  children,
}: {
  icon: LucideIcon;
  title: string;
  text?: string;
  children?: ReactNode;
}) {
  return (
    <div className="m-auto flex max-w-md flex-col items-center px-6 py-12 text-center">
      <Icon className="mb-4 size-9 text-faint" strokeWidth={1.4} aria-hidden />
      <h2 className="text-lg font-semibold">{title}</h2>
      {text && <p className="mt-1.5 text-muted">{text}</p>}
      {children && (
        <div className="mt-5 flex flex-wrap justify-center gap-2">
          {children}
        </div>
      )}
    </div>
  );
}

export function Code({
  children,
  className,
}: {
  children: string;
  className?: string;
}) {
  return (
    <pre
      tabIndex={0}
      className={cx(
        "selectable overflow-auto rounded-md border border-line bg-panel p-3 font-mono text-sm leading-relaxed",
        className,
      )}
    >
      {children}
    </pre>
  );
}
