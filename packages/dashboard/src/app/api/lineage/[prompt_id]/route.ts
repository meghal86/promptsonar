import { NextResponse } from 'next/server';

// See api/risk-registry: no accounts, so saved history is never served.
export async function GET(
  _request: Request,
  { params }: { params: Promise<{ prompt_id: string }> }
) {
  const { prompt_id: promptId } = await params;
  return NextResponse.json({
    prompt_id: promptId,
    status: null,
    history: [],
    storageConfigured: false,
    message: 'No saved scan history is available because persistent storage is not configured.'
  });
}
