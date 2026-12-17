import { useMemo, useState } from "react";
import { attempt, errorText, moveTo, refreshEntries } from "../../lib/actions";
import { groupTree } from "../../lib/browse";
import { api } from "../../lib/api";
import { useT } from "../../lib/i18n";
import { set, toast, useStore } from "../../lib/store";
import type { Group } from "../../lib/types";
import { Modal } from "../ui/Modal";
import { Button, Field, Input, Select } from "../ui/controls";

/** Группы в порядке дерева, с путём в подписи. */
export function groupPaths(groups: Group[]): { value: string; label: string }[] {
  const out: { value: string; label: string }[] = [];
  const walk = (parent: string, path: string) => {
    for (const g of groups.filter((x) => x.parent === parent)) {
      const label = path ? `${path} / ${g.name}` : g.name;
      out.push({ value: g.id, label });
      walk(g.id, label);
    }
  };
  const root = groups.find((g) => g.parent === null);
  if (root) walk(root.id, "");
  return out;
}

export function GroupSelect({ value, onValue }: { value: string; onValue: (id: string) => void }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const options = useMemo(() => groupPaths(groups), [groups]);
  return <Select value={value} onValue={onValue} options={[{ value: "", label: t("group.none") }, ...options]} />;
}

export function GroupDialog({ id, parent, onClose }: { id?: string; parent?: string; onClose: () => void }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const [name, setName] = useState(groups.find((g) => g.id === id)?.name ?? "");
  const [under, setUnder] = useState(parent ?? "");
  const [error, setError] = useState("");
  const submit = async () => {
    if (!name.trim()) return;
    try {
      const next = id
        ? await api<Group[]>("groups.rename", { id, name: name.trim() })
        : await api<Group[]>("groups.create", { name: name.trim(), ...(under && { parent: under }) });
      set({ groups: next });
      onClose();
    } catch (e) {
      setError(errorText(e));
    }
  };
  return (
    <Modal
      title={t(id ? "group.rename" : under ? "group.new_project" : "group.new")}
      width="sm"
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary" disabled={!name.trim()}>
            {t(id ? "rename" : "create")}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label={t("field.title")} error={error}>
          <Input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {!id && (
          <Field label={t("group.parent")}>
            <GroupSelect value={under} onValue={setUnder} />
          </Field>
        )}
      </div>
    </Modal>
  );
}

export function MoveDialog({ ids, onClose }: { ids: string[]; onClose: () => void }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const root = groups.find((g) => g.parent === null)?.id ?? "";
  const [target, setTarget] = useState("");
  const submit = () => {
    onClose();
    set({ marked: [] });
    void moveTo(ids, target || root);
  };
  return (
    <Modal
      title={t("move.title", { n: ids.length })}
      width="sm"
      onClose={onClose}
      onSubmit={submit}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary">
            {t("move.submit")}
          </Button>
        </>
      }
    >
      <Field label={t("field.group")}>
        <GroupSelect value={target} onValue={setTarget} />
      </Field>
    </Modal>
  );
}

/** Перенос группы или проекта вместе со всем содержимым. Внутрь самой себя перенести нельзя. */
export function GroupMoveDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const t = useT();
  const groups = useStore((s) => s.groups);
  const group = groups.find((g) => g.id === id);
  const root = groups.find((g) => g.parent === null)?.id ?? "";
  const inside = useMemo(() => groupTree(groups, id), [groups, id]);
  const options = useMemo(() => groupPaths(groups).filter((o) => !inside.has(o.value)), [groups, inside]);
  const [target, setTarget] = useState(group?.parent && group.parent !== root ? group.parent : "");
  const submit = () =>
    attempt(async () => {
      set({ groups: await api<Group[]>("groups.move", { id, parent: target || null }) });
      await refreshEntries();
      onClose();
      toast(t("toast.group_moved", { name: group?.name ?? "" }), { tone: "ok" });
    });
  return (
    <Modal
      title={t("group.move_title", { name: group?.name ?? "" })}
      width="sm"
      onClose={onClose}
      onSubmit={() => void submit()}
      footer={
        <>
          <Button onClick={onClose}>{t("cancel")}</Button>
          <Button type="submit" variant="primary">
            {t("move.submit")}
          </Button>
        </>
      }
    >
      <Field label={t("group.parent")} hint={t("group.move_hint")}>
        <Select value={target} onValue={setTarget} options={[{ value: "", label: t("group.top") }, ...options]} />
      </Field>
    </Modal>
  );
}
