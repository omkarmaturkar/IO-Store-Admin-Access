// Types of the parts of React 19 the panel uses.
//
// The official ones (@types/react, @types/react-dom) could not be installed where the panel is built (no package
// downloads there); these say the same for what the panel uses. With @types/react installed, delete this file:
// the code needs no change.

declare module "react" {
  export type Key = string | number | bigint;
  export interface ReactElement<P = unknown> { type: unknown; props: P; key: string | null }
  export type ReactNode = ReactElement | string | number | bigint | boolean | null | undefined | Iterable<ReactNode>;
  export type PropsWithChildren<P = unknown> = P & { children?: ReactNode };

  export type SetStateAction<S> = S | ((prev: S) => S);
  export type Dispatch<A> = (value: A) => void;
  export type DependencyList = readonly unknown[];
  export type EffectCallback = () => void | (() => void);
  export interface MutableRefObject<T> { current: T }
  export interface RefObject<T> { current: T | null }
  export type Ref<T> = RefObject<T> | ((el: T | null) => void) | null;

  export function useState<S>(initial: S | (() => S)): [S, Dispatch<SetStateAction<S>>];
  export function useEffect(effect: EffectCallback, deps?: DependencyList): void;
  export function useLayoutEffect(effect: EffectCallback, deps?: DependencyList): void;
  export function useRef<T>(initial: T): MutableRefObject<T>;
  export function useRef<T>(initial: T | null): RefObject<T>;
  export function useMemo<T>(factory: () => T, deps: DependencyList): T;
  export function useCallback<T extends (...args: never[]) => unknown>(fn: T, deps: DependencyList): T;
  export function useReducer<S, A>(reducer: (state: S, action: A) => S, initial: S): [S, Dispatch<A>];
  export function useId(): string;

  export interface Provider<T> { (props: { value: T; children?: ReactNode }): ReactElement | null }
  export interface Context<T> { Provider: Provider<T> }
  export function createContext<T>(value: T): Context<T>;
  export function useContext<T>(context: Context<T>): T;

  export type FC<P = Record<string, never>> = (props: P) => ReactNode;
  export const Fragment: (props: { children?: ReactNode }) => ReactElement | null;
  export const StrictMode: (props: { children?: ReactNode }) => ReactElement | null;
  export function memo<P>(component: FC<P>): FC<P>;
  export function cloneElement<P>(element: ReactElement<P>, props?: Partial<P> & { key?: Key }, ...children: ReactNode[]): ReactElement<P>;
  export function isValidElement<P>(value: unknown): value is ReactElement<P>;

  export type CSSProperties = { [property: string]: string | number | undefined };

  interface BaseEvent<T, E extends Event> {
    nativeEvent: E;
    currentTarget: T;
    target: EventTarget;
    defaultPrevented: boolean;
    preventDefault(): void;
    stopPropagation(): void;
  }
  export type SyntheticEvent<T = Element> = BaseEvent<T, Event>;
  export interface MouseEvent<T = Element> extends BaseEvent<T, globalThis.MouseEvent> {
    button: number; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean; altKey: boolean;
    clientX: number; clientY: number;
  }
  export interface KeyboardEvent<T = Element> extends BaseEvent<T, globalThis.KeyboardEvent> {
    key: string; code: string; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean; altKey: boolean;
  }
  export interface ChangeEvent<T = Element> extends BaseEvent<T, Event> { target: EventTarget & T }
  export type FormEvent<T = Element> = BaseEvent<T, Event>;
  export type FocusEvent<T = Element> = BaseEvent<T, globalThis.FocusEvent>;
  export interface DragEvent<T = Element> extends MouseEvent<T> { dataTransfer: DataTransfer }
  export interface ClipboardEvent<T = Element> extends BaseEvent<T, globalThis.ClipboardEvent> {
    clipboardData: DataTransfer;
  }

  type Handler<E> = (event: E) => void;
  /** The attributes the panel uses; aria-* and data-* and others are allowed too. */
  export interface HTMLAttributes<T = Element> {
    key?: Key | null;
    ref?: Ref<T>;
    children?: ReactNode;
    className?: string;
    id?: string;
    style?: CSSProperties;
    title?: string;
    role?: string;
    tabIndex?: number;
    hidden?: boolean;
    lang?: string;
    dir?: string;
    // forms
    type?: string;
    name?: string;
    value?: string | number | readonly string[];
    defaultValue?: string | number;
    checked?: boolean;
    defaultChecked?: boolean;
    disabled?: boolean;
    readOnly?: boolean;
    required?: boolean;
    placeholder?: string;
    autoComplete?: string;
    autoFocus?: boolean;
    spellCheck?: boolean | "true" | "false";
    min?: string | number;
    max?: string | number;
    step?: string | number;
    maxLength?: number;
    minLength?: number;
    rows?: number;
    cols?: number;
    accept?: string;
    multiple?: boolean;
    htmlFor?: string;
    list?: string;
    pattern?: string;
    inputMode?: string;
    autoCapitalize?: string;
    noValidate?: boolean;
    label?: string;
    selected?: boolean;
    open?: boolean;
    // links and media
    href?: string;
    target?: string;
    rel?: string;
    download?: string | boolean;
    src?: string;
    alt?: string;
    width?: string | number;
    height?: string | number;
    loading?: "lazy" | "eager";
    draggable?: boolean;
    colSpan?: number;
    rowSpan?: number;
    scope?: string;
    // events
    onClick?: Handler<MouseEvent<T>>;
    onDoubleClick?: Handler<MouseEvent<T>>;
    onMouseDown?: Handler<MouseEvent<T>>;
    onMouseUp?: Handler<MouseEvent<T>>;
    onMouseEnter?: Handler<MouseEvent<T>>;
    onMouseLeave?: Handler<MouseEvent<T>>;
    onKeyDown?: Handler<KeyboardEvent<T>>;
    onKeyUp?: Handler<KeyboardEvent<T>>;
    onChange?: Handler<ChangeEvent<T>>;
    onInput?: Handler<FormEvent<T>>;
    onInputCapture?: Handler<FormEvent<T>>;
    onSubmit?: Handler<FormEvent<T>>;
    onFocus?: Handler<FocusEvent<T>>;
    onBlur?: Handler<FocusEvent<T>>;
    onToggle?: Handler<SyntheticEvent<T>>;
    onPaste?: Handler<ClipboardEvent<T>>;
    onDragOver?: Handler<DragEvent<T>>;
    onDragEnter?: Handler<DragEvent<T>>;
    onDragLeave?: Handler<DragEvent<T>>;
    onDrop?: Handler<DragEvent<T>>;
    onLoad?: Handler<SyntheticEvent<T>>;
    onError?: Handler<SyntheticEvent<T>>;
    // svg and anything else (aria-*, data-*, svg presentation attributes)
    [attribute: `aria-${string}`]: string | number | boolean | undefined;
    [attribute: `data-${string}`]: string | number | boolean | undefined;
    viewBox?: string;
    fill?: string;
    stroke?: string;
    strokeWidth?: string | number;
    strokeLinecap?: string;
    strokeLinejoin?: string;
    d?: string;
    cx?: string | number;
    cy?: string | number;
    r?: string | number;
    rx?: string | number;
    x?: string | number;
    y?: string | number;
    points?: string;
    xmlns?: string;
  }
}

declare module "react/jsx-runtime" {
  import type { HTMLAttributes, Key, ReactElement, ReactNode } from "react";
  export namespace JSX {
    type Element = ReactElement;
    interface ElementAttributesProperty { props: unknown }
    interface ElementChildrenAttribute { children: unknown }
    interface IntrinsicAttributes { key?: Key | null }
    interface IntrinsicElements {
      a: HTMLAttributes<HTMLAnchorElement>;
      button: HTMLAttributes<HTMLButtonElement>;
      input: HTMLAttributes<HTMLInputElement>;
      textarea: HTMLAttributes<HTMLTextAreaElement>;
      select: HTMLAttributes<HTMLSelectElement>;
      option: HTMLAttributes<HTMLOptionElement>;
      form: HTMLAttributes<HTMLFormElement>;
      label: HTMLAttributes<HTMLLabelElement>;
      img: HTMLAttributes<HTMLImageElement>;
      div: HTMLAttributes<HTMLDivElement>;
      span: HTMLAttributes<HTMLSpanElement>;
      details: HTMLAttributes<HTMLDetailsElement>;
      table: HTMLAttributes<HTMLTableElement>;
      tr: HTMLAttributes<HTMLTableRowElement>;
      [tag: string]: HTMLAttributes<HTMLElement>;
    }
  }
  export function jsx(type: unknown, props: unknown, key?: Key): ReactElement;
  export function jsxs(type: unknown, props: unknown, key?: Key): ReactElement;
  export const Fragment: (props: { children?: ReactNode }) => ReactElement | null;
}

declare module "react-dom/client" {
  import type { ReactNode } from "react";
  export interface Root { render(children: ReactNode): void; unmount(): void }
  export function createRoot(container: Element): Root;
}

declare module "react-dom" {
  import type { ReactNode } from "react";
  export function createPortal(children: ReactNode, container: Element): ReactNode;
  export function flushSync<R>(fn: () => R): R;
}
