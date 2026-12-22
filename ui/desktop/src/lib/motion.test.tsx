// SPDX-License-Identifier: MIT

import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Grow, useFlip } from "./motion";

const ROW = 40;
const animate = vi.fn();
const realMatchMedia = window.matchMedia;

function List({ items }: { items: string[] }) {
  const ref = useFlip<HTMLUListElement>();
  return (
    <ul ref={ref}>
      {items.map((i) => (
        <li key={i} data-flip-key={i}>
          {i}
        </li>
      ))}
    </ul>
  );
}

/** Which element each call animated, with its first keyframe. */
const calls = () =>
  animate.mock.calls.map((args, i) => [
    (animate.mock.contexts[i] as HTMLElement).textContent,
    args[0][0],
  ]);

beforeEach(() => {
  animate.mockClear();
  Element.prototype.animate = animate as unknown as Element["animate"];
  Object.defineProperty(HTMLElement.prototype, "offsetTop", {
    configurable: true,
    get(this: HTMLElement) {
      return Array.from(this.parentElement!.children).indexOf(this) * ROW;
    },
  });
});

afterEach(() => {
  cleanup();
  window.matchMedia = realMatchMedia;
  delete (Element.prototype as Partial<Element>).animate;
  delete (HTMLElement.prototype as { offsetTop?: number }).offsetTop;
});

function reduceMotion() {
  window.matchMedia = (query: string) => ({
    ...realMatchMedia(query),
    matches: query.includes("reduced-motion"),
  });
}

describe("useFlip", () => {
  it("is still on mount and on a refresh that keeps the order", () => {
    const view = render(<List items={["a", "b"]} />);
    view.rerender(<List items={["a", "b"]} />);
    expect(animate).not.toHaveBeenCalled();
  });

  it("slides moved rows from their old place and fades in new ones", () => {
    const view = render(<List items={["a", "b"]} />);
    view.rerender(<List items={["b", "a", "c"]} />);
    expect(calls()).toEqual([
      ["b", { transform: `translateY(${ROW}px)` }],
      ["a", { transform: `translateY(-${ROW}px)` }],
      ["c", { opacity: 0 }],
    ]);
  });

  it("does nothing under reduced motion", () => {
    reduceMotion();
    const view = render(<List items={["a", "b"]} />);
    view.rerender(<List items={["b", "a", "c"]} />);
    expect(animate).not.toHaveBeenCalled();
  });
});

describe("Grow", () => {
  const bar = (value: string, from?: string) => <Grow dimension="width" value={value} from={from} />;

  it("enters once, then eases only between changed values", () => {
    const view = render(bar("40%", "0%"));
    view.rerender(bar("40%", "0%"));
    view.rerender(bar("70%", "0%"));
    expect(animate.mock.calls.map((c) => c[0])).toEqual([
      [{ width: "0%" }, { width: "40%" }],
      [{ width: "40%" }, { width: "70%" }],
    ]);
  });

  it("has no entrance without `from`", () => {
    render(bar("40%"));
    expect(animate).not.toHaveBeenCalled();
  });

  it("applies the value without motion under reduced motion", () => {
    reduceMotion();
    const view = render(bar("40%", "0%"));
    view.rerender(bar("70%", "0%"));
    expect(animate).not.toHaveBeenCalled();
    expect((view.container.firstChild as HTMLElement).style.width).toBe("70%");
  });
});
