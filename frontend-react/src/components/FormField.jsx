// 团队表单原语（规范第 5 条）：每个表单控件必须包裹其中，且带可见 label 与校验状态。
import {Description, FieldError, Label, TextField} from "@heroui/react";

export default function FormField({
  label,
  description,
  error,
  isRequired,
  children,
  className,
}) {
  return (
    <TextField
      className={className}
      isRequired={isRequired}
      isInvalid={Boolean(error)}
      validationBehavior="aria"
    >
      <Label>{label}</Label>
      {children}
      {description ? <Description>{description}</Description> : null}
      {error ? <FieldError>{error}</FieldError> : null}
    </TextField>
  );
}
