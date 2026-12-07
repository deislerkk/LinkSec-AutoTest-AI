import { Button } from "@heroui/react";
import { CircleQuestion } from "@gravity-ui/icons";
import { useNavigate } from "react-router-dom";

import { EmptyState, PageContainer } from "@/components/ui";

export function NotFoundPage() {
  const navigate = useNavigate();

  return (
    <PageContainer>
      <div className="flex min-h-[60vh] items-center justify-center">
        <EmptyState
          action={
            <Button variant="secondary" onPress={() => navigate("/")}>
              返回总览面板
            </Button>
          }
          hint="页面不存在或已被移除。请从左侧导航重新进入。"
          icon={<CircleQuestion className="size-5" />}
          title="404 · 找不到该页面"
        />
      </div>
    </PageContainer>
  );
}
