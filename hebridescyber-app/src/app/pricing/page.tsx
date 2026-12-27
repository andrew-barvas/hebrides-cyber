// The page itself is PricingPlans.tsx, which runs in the browser. Whether free
// trials are open is a server setting, so it is read here and passed down.
import { trialsOffered } from "@/lib/trial";
import PricingPlans from "./PricingPlans";

export default function PricingPage() {
  return <PricingPlans trial={trialsOffered()} />;
}
