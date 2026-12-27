/** What is used of the package, which brings no types of its own. */
declare module "qrcode" {
  const QRCode: { toDataURL(text: string, options: { errorCorrectionLevel: "M"; margin: number; width: number }): Promise<string> };
  export default QRCode;
}
