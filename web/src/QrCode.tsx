import { useEffect, useRef } from "react";
import qrcode from "qrcode-generator";

/** Renders the otpauth:// URI as a scannable QR code. */
export default function QrCode({ text }: { text: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!text) return;
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    if (ref.current) ref.current.innerHTML = qr.createSvgTag({ cellSize: 4, margin: 8 });
  }, [text]);
  return <div className="qr" ref={ref} aria-label="验证器二维码" />;
}
