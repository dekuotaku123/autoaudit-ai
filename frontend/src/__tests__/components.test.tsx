import { render, screen } from "@testing-library/react";
import { SeverityBadge, ControlStatusBadge } from "@/components/badges";
import { SeverityBar } from "@/components/charts";
import { EmptyState, ErrorState, TooltipProvider } from "@/components/ui";

const wrap = (ui: React.ReactNode) => render(<TooltipProvider>{ui}</TooltipProvider>);

describe("components", () => {
  it("renders severity and control status badges", () => {
    wrap(
      <>
        <SeverityBadge severity="critical" />
        <ControlStatusBadge status="requires_human_verification" />
      </>,
    );
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("Needs human verification")).toBeInTheDocument();
  });

  it("severity bar shows the real total and handles zero findings", () => {
    const { rerender } = wrap(<SeverityBar counts={{ critical: 2, low: 3 }} />);
    expect(screen.getByText("5")).toBeInTheDocument();
    rerender(
      <TooltipProvider>
        <SeverityBar counts={{}} />
      </TooltipProvider>,
    );
    expect(screen.getByText("No findings")).toBeInTheDocument();
  });

  it("renders empty and error states", () => {
    render(
      <>
        <EmptyState title="Nothing here" description="desc" />
        <ErrorState error={new Error("boom")} />
      </>,
    );
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("boom");
  });
});
