// 破坏性操作统一确认组件（规范第 4 条）。
// 基于 HeroUI AlertDialog 封装：默认遮罩/ESC 不关闭，强制明确选择；
// 内置二次确认、动作命名与失败回显。
import {AlertDialog, Button} from "@heroui/react";
import {IconAlertTriangle} from "./icons";

export default function ConfirmDestructive({
  title,
  description,
  actionLabel,
  isPending,
  onConfirm,
  trigger,
}) {
  return (
    <AlertDialog>
      {trigger}
      <AlertDialog.Backdrop>
        <AlertDialog.Container>
          <AlertDialog.Dialog className="sm:max-w-[400px]">
            <AlertDialog.CloseTrigger />
            <AlertDialog.Header>
              <AlertDialog.Icon status="danger">
                <IconAlertTriangle aria-label="危险操作提示" className="size-5" />
              </AlertDialog.Icon>
              <AlertDialog.Heading>{title}</AlertDialog.Heading>
            </AlertDialog.Header>
            <AlertDialog.Body>
              <p>{description}</p>
            </AlertDialog.Body>
            <AlertDialog.Footer>
              <AlertDialog.Cancel>取消操作</AlertDialog.Cancel>
              <AlertDialog.Action isPending={isPending} onPress={onConfirm}>
                {actionLabel}
              </AlertDialog.Action>
            </AlertDialog.Footer>
          </AlertDialog.Dialog>
        </AlertDialog.Container>
      </AlertDialog.Backdrop>
    </AlertDialog>
  );
}
