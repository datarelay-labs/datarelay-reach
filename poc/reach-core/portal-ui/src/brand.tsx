import symbol from "../assets/brand/reach-symbol.svg";

/** Reach's own symbol (assets/brand), passed to the Foundation as the product mark. */
export function ReachMark({ size = "sidebar" }: { size?: "sidebar" | "login" }) {
  return (
    <img
      className="reach-mark"
      data-size={size}
      src={symbol}
      alt=""
      width={48}
      height={42}
    />
  );
}
