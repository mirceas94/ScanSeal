/** Build-time app version injected from ui/package.json via Vite define. */
export const APP_VERSION: string = typeof __APP_VERSION__ === "string" && __APP_VERSION__ ? __APP_VERSION__ : "0.3.4"
