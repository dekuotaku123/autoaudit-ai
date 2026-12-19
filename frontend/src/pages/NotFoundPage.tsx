import { Link } from "react-router-dom";
import { Compass } from "lucide-react";
import { EmptyState, buttonVariants } from "@/components/ui";

export default function NotFoundPage() {
  return (
    <EmptyState
      icon={Compass}
      title="Page not found"
      description="The page you are looking for does not exist, or you do not have access to it."
      action={
        <Link to="/dashboard" className={buttonVariants({ variant: "outline" })}>
          Back to dashboard
        </Link>
      }
    />
  );
}
