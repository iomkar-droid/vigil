import { NextRequest, NextResponse } from "next/server"

export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url)
  const target = searchParams.get("url")
  const res = await fetch(target!, { headers: { Accept: "text/xml" } })   // VULN: SSRF
  const text = await res.text()
  return new NextResponse(text, { headers: { "Access-Control-Allow-Origin": "*" } })   // VULN: CORS wildcard
}

export async function POST(request: NextRequest) {
  const { id } = await request.json()
  try {
    const res = await fetch("https://api.example.com/items/" + encodeURIComponent(id))  // safe: fixed host
    return NextResponse.json(await res.json())
  } catch (error) {
    return NextResponse.json({ details: error instanceof Error ? error.message : "x" }, { status: 500 })  // VULN: error leak
  }
}
