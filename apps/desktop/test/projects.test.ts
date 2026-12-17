import { describe, expect, it } from "vitest";
import { groupTrail, projectsOf, sectionsOf } from "../src/lib/browse";
import type { Group } from "../src/lib/types";
import { entry } from "./util";

const groups: Group[] = [
  { id: "root", parent: null, name: "Root" },
  { id: "co", parent: "root", name: "Acme" },
  { id: "crm", parent: "co", name: "CRM" },
  { id: "api", parent: "crm", name: "API" },
  { id: "site", parent: "co", name: "Web" },
];

describe("проекты в группах", () => {
  it("записи прямо в группе идут первыми, затем по проектам с путём", () => {
    const list = [entry({ id: "a", group: "co" }), entry({ id: "b", group: "api" }), entry({ id: "c", group: "site" }), entry({ id: "d", group: "crm" })];
    const sections = sectionsOf(list, { section: "group", id: "co" }, false, groups);
    expect(sections.map((s) => [s.id, s.title, s.items.map((e) => e.id)])).toEqual([
      ["here", undefined, ["a"]],
      ["group:crm", "CRM", ["d"]],
      ["group:api", "CRM / API", ["b"]],
      ["group:site", "Web", ["c"]],
    ]);
  });

  it("без записей в проектах список общий, поиск всегда общий", () => {
    const list = [entry({ id: "a", group: "co" })];
    expect(sectionsOf(list, { section: "group", id: "co" }, false, groups).map((s) => s.id)).toEqual(["flat"]);
    const mixed = [entry({ id: "a", group: "co" }), entry({ id: "b", group: "api" })];
    expect(sectionsOf(mixed, { section: "group", id: "co" }, true, groups).map((s) => s.id)).toEqual(["flat"]);
  });

  it("путь и дерево проектов", () => {
    expect(groupTrail(groups, "api").map((g) => g.name)).toEqual(["Acme", "CRM", "API"]);
    expect(projectsOf(groups, "co").map((p) => p.path)).toEqual(["CRM", "CRM / API", "Web"]);
  });
});
