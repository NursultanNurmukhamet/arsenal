import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// jsdom не считает раскладку: сетке нужен размер, чтобы виртуализация что-то показала.
class FakeResizeObserver {
  constructor(private readonly notify: ResizeObserverCallback) {}
  observe(target: Element) {
    const box = { inlineSize: 1200, blockSize: 800 };
    const entry = { target, contentRect: target.getBoundingClientRect(), borderBoxSize: [box], contentBoxSize: [box], devicePixelContentBoxSize: [box] };
    this.notify([entry], this);
  }
  unobserve() {}
  disconnect() {}
}
vi.stubGlobal("ResizeObserver", FakeResizeObserver);
for (const [name, value] of [["offsetWidth", 1200], ["clientWidth", 1200], ["offsetHeight", 800], ["clientHeight", 800]] as const)
  Object.defineProperty(HTMLElement.prototype, name, { configurable: true, value });
HTMLElement.prototype.scrollTo = () => undefined as never;

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  localStorage.clear();
});
