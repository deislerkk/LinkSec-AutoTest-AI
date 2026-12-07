import type { ReactNode } from "react";
import { Modal } from "@heroui/react";

interface ModalShellProps {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  size?: "sm" | "md" | "lg" | "cover";
}

/** 统一的弹窗外壳；表单弹窗在 children 中放 HeroUI Form。 */
export function ModalShell({
  isOpen,
  onOpenChange,
  title,
  description,
  children,
  footer,
  size = "md",
}: ModalShellProps) {
  return (
    <Modal.Backdrop isOpen={isOpen} onOpenChange={onOpenChange} variant="opaque">
      <Modal.Container size={size}>
        <Modal.Dialog>
          <Modal.CloseTrigger />
          <Modal.Header>
            <Modal.Heading className="text-base font-semibold">{title}</Modal.Heading>
            {description ? <p className="mt-1 text-sm text-muted">{description}</p> : null}
          </Modal.Header>
          <Modal.Body>{children}</Modal.Body>
          {footer ? <Modal.Footer>{footer}</Modal.Footer> : null}
        </Modal.Dialog>
      </Modal.Container>
    </Modal.Backdrop>
  );
}
