import { describe, expect, it } from "vitest";
import { search } from "../src/lib/search";
import { entry } from "./util";

const ids = (found: { id: string }[]) => found.map((e) => e.id);

describe("поиск", () => {
  const list = [
    entry({ id: "a", title: "db-main", attrs: { host: "10.0.0.5", env: "prod", provider: "Hetzner" }, tags: ["postgres"] }),
    entry({ id: "b", title: "Почта", kind: "password", notes: "Общий ящик", username: "team" }),
    entry({ id: "c", title: "web main", attrs: { host: "db-main.example.net", env: "dev", custom: "стойка 7" } }),
  ];

  it("ищет по названию, хосту, тегам, заметкам и своим полям", () => {
    expect(ids(search(list, "10.0.0"))).toEqual(["a"]);
    expect(ids(search(list, "POSTGRES"))).toEqual(["a"]);
    expect(ids(search(list, "ящик"))).toEqual(["b"]);
    expect(ids(search(list, "стойка"))).toEqual(["c"]);
    expect(search(list, "нет такого")).toEqual([]);
  });

  it("ставит совпадение в названии выше совпадения в хосте", () => {
    expect(ids(search(list, "db-main"))).toEqual(["a", "c"]);
  });

  it("требует все слова и понимает операторы", () => {
    expect(ids(search(list, "main env:prod"))).toEqual(["a"]);
    expect(ids(search(list, "kind:password"))).toEqual(["b"]);
    expect(ids(search(list, "tag:postgres provider:hetzner"))).toEqual(["a"]);
    expect(ids(search(list, "main postgres"))).toEqual(["a"]);
  });

  it("не находит записи по картинке обложки и по именам секретных полей", () => {
    const e = entry({ secrets: ["RecoveryCode"], attrs: { cover: "data:image/webp;base64,QUJDREVG" } });
    expect(search([e], "QUJDREVG")).toEqual([]);
    expect(search([e], "RecoveryCode")).toEqual([]);
  });

  it("укладывается в 100 мс на 5000 записей, включая первый запрос", () => {
    const many = Array.from({ length: 5000 }, (_, i) =>
      entry({ id: String(i), title: `web-${i}`, notes: "заметка ".repeat(30), tags: ["nginx", `t${i % 50}`], attrs: { host: `10.0.${i % 255}.1`, env: "dev" } }),
    );
    const started = performance.now();
    expect(search(many, "web 10.0.7 nginx").length).toBeGreaterThan(0);
    expect(performance.now() - started).toBeLessThan(100);
  });
});
