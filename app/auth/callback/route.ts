import { NextResponse } from "next/server";
import { supabase } from "@/lib/supabase";

export async function GET(request: Request) {
  const requestUrl = new URL(request.url);
  const code = requestUrl.searchParams.get("code");
  const next = requestUrl.searchParams.get("next") || "/";

  if (code) {
    try {
      await supabase.auth.exchangeCodeForSession(code);
    } catch (e) {
      console.warn("OAuth code exchange error:", e);
    }
  }

  // Redirect to dashboard or designated redirect target
  return NextResponse.redirect(new URL(next, requestUrl.origin));
}
