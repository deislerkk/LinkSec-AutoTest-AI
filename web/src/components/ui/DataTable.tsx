import type { ReactNode } from "react";
import { Table } from "@heroui/react";

import { cn } from "@/lib/cn";

import { EmptyState, ErrorState, TableSkeleton } from "./States";

export interface DataTableColumn<T> {
  id: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  isRowHeader?: boolean;
  className?: string;
}

export interface DataTableEmpty {
  icon?: ReactNode;
  title: ReactNode;
  hint?: ReactNode;
  action?: ReactNode;
}

export interface DataTableProps<T> {
  ariaLabel: string;
  columns: DataTableColumn<T>[];
  rows: T[];
  getRowId: (row: T) => string;
  isLoading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  empty?: DataTableEmpty;
  footer?: ReactNode;
  className?: string;
  minWidthClassName?: string;
}

/**
 * 控制台标准表格：HeroUI Table + 统一空态/加载态/错误态。
 * 行内操作放在操作列（OverflowMenu / Button），不依赖整行点击。
 */
export function DataTable<T>({
  ariaLabel,
  columns,
  rows,
  getRowId,
  isLoading = false,
  error = null,
  onRetry,
  empty,
  footer,
  className,
  minWidthClassName = "min-w-[760px]",
}: DataTableProps<T>) {
  if (error) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  return (
    <Table className={className} variant="secondary">
      <Table.ScrollContainer>
        <Table.Content aria-label={ariaLabel} className={minWidthClassName}>
          <Table.Header>
            {columns.map((column) => (
              <Table.Column
                className={column.className}
                id={column.id}
                isRowHeader={column.isRowHeader}
                key={column.id}
              >
                {column.header}
              </Table.Column>
            ))}
          </Table.Header>
          <Table.Body
            renderEmptyState={() =>
              isLoading ? (
                <TableSkeleton />
              ) : (
                <EmptyState
                  action={empty?.action}
                  hint={empty?.hint}
                  icon={empty?.icon}
                  title={empty?.title ?? "暂无数据"}
                />
              )
            }
          >
            {rows.map((row) => (
              <Table.Row id={getRowId(row)} key={getRowId(row)}>
                {columns.map((column) => (
                  <Table.Cell className={cn("align-middle", column.className)} key={column.id}>
                    {column.cell(row)}
                  </Table.Cell>
                ))}
              </Table.Row>
            ))}
          </Table.Body>
        </Table.Content>
      </Table.ScrollContainer>
      {footer ? <Table.Footer>{footer}</Table.Footer> : null}
    </Table>
  );
}
