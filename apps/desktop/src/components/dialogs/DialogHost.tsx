import { closeDialog, useStore } from "../../lib/store";
import { AgentEdit, AgentExtend, Whitelist } from "./AgentDialogs";
import { AgentWizard } from "./AgentWizard";
import { ConflictsDialog } from "./ConflictsDialog";
import { ExportWizard } from "./ExportWizard";
import { GeneratorDialog } from "./GeneratorDialog";
import { GroupDialog, GroupMoveDialog, MoveDialog } from "./GroupDialogs";
import { ImportWizard } from "./ImportWizard";
import { NewEntryDialog } from "./NewEntryDialog";
import { RecoveryDialog } from "./RecoveryDialog";
import { RotateWizard } from "./RotateWizard";
import { CopyIdDialog, SshConfigDialog } from "./SshDialogs";
import { BackupVerifyDialog, ChangePasswordDialog, DeleteDialog, KdfDialog, WelcomeDialog } from "./VaultDialogs";

export function DialogHost() {
  const dialog = useStore((s) => s.dialog);
  const onClose = closeDialog;
  switch (dialog?.type) {
    case undefined:
      return null;
    case "new":
      return <NewEntryDialog kind={dialog.kind} onClose={onClose} />;
    case "generator":
      return <GeneratorDialog onClose={onClose} />;
    case "import":
      return <ImportWizard path={dialog.path} source={dialog.source} onClose={onClose} />;
    case "export":
      return <ExportWizard ids={dialog.ids} group={dialog.group} onClose={onClose} />;
    case "rotate":
      return <RotateWizard server={dialog.server} keyId={dialog.key} onClose={onClose} />;
    case "copy_id":
      return <CopyIdDialog server={dialog.server} onClose={onClose} />;
    case "agent_new":
      return <AgentWizard onClose={onClose} />;
    case "agent_edit":
      return <AgentEdit id={dialog.id} onClose={onClose} />;
    case "agent_extend":
      return <AgentExtend id={dialog.id} onClose={onClose} />;
    case "whitelist":
      return <Whitelist onClose={onClose} />;
    case "conflicts":
      return <ConflictsDialog onClose={onClose} />;
    case "group":
      return <GroupDialog id={dialog.id} parent={dialog.parent} onClose={onClose} />;
    case "group_move":
      return <GroupMoveDialog id={dialog.id} onClose={onClose} />;
    case "move":
      return <MoveDialog ids={dialog.ids} onClose={onClose} />;
    case "delete":
      return <DeleteDialog id={dialog.id} onClose={onClose} />;
    case "change_password":
      return <ChangePasswordDialog onClose={onClose} />;
    case "kdf":
      return <KdfDialog onClose={onClose} />;
    case "recovery":
      return <RecoveryDialog onClose={onClose} />;
    case "ssh_config":
      return <SshConfigDialog onClose={onClose} />;
    case "backup_verify":
      return <BackupVerifyDialog onClose={onClose} />;
    case "welcome":
      return <WelcomeDialog onClose={onClose} />;
  }
}
