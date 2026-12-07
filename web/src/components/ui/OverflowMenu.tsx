import type { ReactNode } from "react";
import { Button, Dropdown, Label } from "@heroui/react";
import { EllipsisVertical } from "@gravity-ui/icons";

export interface OverflowAction {
  id: string;
  label: string;
  icon?: ReactNode;
  danger?: boolean;
  isDisabled?: boolean;
}

/** 表格行内操作收进三点菜单，避免操作标签竖排换行。 */
export function OverflowMenu({
  actions,
  onAction,
  ariaLabel = "更多操作",
}: {
  actions: OverflowAction[];
  onAction: (id: string) => void;
  ariaLabel?: string;
}) {
  if (actions.length === 0) return null;

  return (
    <Dropdown>
      <Button isIconOnly aria-label={ariaLabel} size="sm" variant="tertiary">
        <EllipsisVertical className="size-4" />
      </Button>
      <Dropdown.Popover>
        <Dropdown.Menu onAction={(key) => onAction(String(key))}>
          {actions.map((action) => (
            <Dropdown.Item
              id={action.id}
              isDisabled={action.isDisabled}
              key={action.id}
              textValue={action.label}
              variant={action.danger ? "danger" : "default"}
            >
              <Label>
                <span className="flex items-center gap-2">
                  {action.icon ? <span className="[&_svg]:size-4">{action.icon}</span> : null}
                  {action.label}
                </span>
              </Label>
            </Dropdown.Item>
          ))}
        </Dropdown.Menu>
      </Dropdown.Popover>
    </Dropdown>
  );
}
