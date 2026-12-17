import { Copy, FolderInput, ShieldCheck, Globe, KeyRound, KeySquare, PlugZap, RefreshCw, SquareTerminal, Star, Trash2, Upload, User, Wifi } from "lucide-react";
import { checkServers, connect, copyCommand, copyTotp, copyValue, copySecret, loadKey, openLink, toggleFavorite, trash, unloadKey } from "../../lib/actions";
import { tr } from "../../lib/i18n";
import { get, openDialog, set } from "../../lib/store";
import type { EntryView } from "../../lib/types";
import type { MenuItem } from "../ui/Menu";

/** id ключа, которым пользуется запись: у сервера это привязанный ключ. */
export const keyOf = (e: EntryView) => (e.kind === "ssh_key" ? e.id : e.attrs.key);

export const mainSecret = (e: EntryView) => (e.kind === "token" ? "value" : "Password");

export function entryMenu(e: EntryView): MenuItem[] {
  const key = keyOf(e);
  const loaded = get().status?.loaded_keys.some((k) => k.entry === key) ?? false;
  const secret = mainSecret(e);
  const items: (MenuItem | false)[] = [
    e.kind === "server" && { label: tr("connect"), icon: SquareTerminal, run: () => void connect(e) },
    !!key && {
      label: tr(loaded ? "key.unload" : "key.load"),
      icon: loaded ? PlugZap : KeyRound,
      run: () => void (loaded ? unloadKey(key) : loadKey(e.id)),
    },
    e.kind === "server" && { label: tr("menu.check"), icon: Wifi, run: () => void checkServers([e.id]) },
    !!e.attrs.host && { label: tr("menu.copy_host"), icon: Copy, separated: true, run: () => void copyValue(e.attrs.host ?? "") },
    e.kind === "server" && { label: tr("menu.copy_command"), icon: Copy, run: () => void copyCommand(e.id) },
    !!e.attrs.public_key && { label: tr("menu.copy_public"), icon: Copy, separated: true, run: () => void copyValue(e.attrs.public_key ?? "") },
    !!e.username && { label: tr("menu.copy_user"), icon: User, run: () => void copyValue(e.username) },
    e.kind !== "ssh_key" &&
      e.secrets.includes(secret) && {
        label: tr(e.kind === "token" ? "menu.copy_token" : "menu.copy_password"),
        icon: KeySquare,
        run: () => void copySecret(e.id, secret),
      },
    e.secrets.includes("otp") && { label: tr("menu.copy_totp"), icon: ShieldCheck, run: () => void copyTotp(e.id) },
    !!e.url && { label: tr("menu.open_url"), icon: Globe, run: () => void openLink(e.url) },
    e.kind === "server" && { label: tr("menu.copy_id"), icon: Upload, separated: true, run: () => openDialog({ type: "copy_id", server: e.id }) },
    e.kind === "server" && { label: tr("menu.rotate"), icon: RefreshCw, run: () => openDialog({ type: "rotate", server: e.id }) },
    e.kind === "ssh_key" && { label: tr("menu.rotate"), icon: RefreshCw, run: () => openDialog({ type: "rotate", key: e.id }) },
    { label: tr(e.favorite ? "favorite.remove" : "favorite.add"), icon: Star, separated: true, run: () => void toggleFavorite(e) },
    { label: tr("menu.move"), icon: FolderInput, run: () => openDialog({ type: "move", ids: [e.id] }) },
    {
      label: tr("menu.export"),
      icon: Upload,
      run: () => openDialog({ type: "export", ids: [e.id] }),
    },
    { label: tr("menu.trash"), icon: Trash2, danger: true, separated: true, run: () => void trash([e.id]) },
  ];
  return items.filter((i) => i !== false);
}

export function toggleMark(id: string) {
  set((s) => ({ marked: s.marked.includes(id) ? s.marked.filter((m) => m !== id) : [...s.marked, id] }));
}
