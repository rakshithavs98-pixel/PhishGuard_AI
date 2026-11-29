import type {Metadata,Viewport} from "next";
import "./globals.css";
export const metadata:Metadata={title:"PhishGuard AI — Multi-channel Scam Defense",description:"Evidence-backed phishing screening across email, messages, screenshots, URLs and QR codes.",applicationName:"PhishGuard AI",manifest:"/manifest.webmanifest",appleWebApp:{capable:true,statusBarStyle:"black-translucent",title:"PhishGuard AI"},icons:{icon:[{url:"/icon.svg",type:"image/svg+xml"},{url:"/icon-192.png",sizes:"192x192",type:"image/png"}],apple:"/icon-192.png"}};
export const viewport:Viewport={themeColor:"#07101e",width:"device-width",initialScale:1,viewportFit:"cover"};
export default function RootLayout({children}:{children:React.ReactNode}){return <html lang="en"><body>{children}<script dangerouslySetInnerHTML={{__html:"if('serviceWorker' in navigator && location.protocol==='https:'){window.addEventListener('load',()=>navigator.serviceWorker.register('/sw.js').catch(()=>{}))}"}}/></body></html>;}
