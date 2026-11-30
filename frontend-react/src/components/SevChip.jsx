// 风险严重度徽标（语义映射到平台 risk-* token）。
import {Chip} from "@heroui/react";

const SEV = {
  critical: {label: "严重", className: "text-risk-critical"},
  high: {label: "高危", className: "text-risk-high"},
  medium: {label: "中危", className: "text-risk-medium"},
  low: {label: "低危", className: "text-risk-low"},
  info: {label: "提示", className: "text-muted-foreground"},
};

export default function SevChip({severity}) {
  const s = SEV[severity] || SEV.info;
  return (
    <Chip color="neutral" size="sm" variant="flat" className={s.className}>
      {s.label}
    </Chip>
  );
}
