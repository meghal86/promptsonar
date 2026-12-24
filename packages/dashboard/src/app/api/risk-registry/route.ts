import { NextResponse } from 'next/server';

// There are no user accounts, so saved scans have no owner to check against:
// this route never reads the database (it used the service-role key, which
// bypasses row-level security). Restore the query only behind authentication.
export async function GET() {
  return NextResponse.json({
    incidents: [],
    storageConfigured: false,
    message: 'No risk list is available because persistent storage is not configured.'
  });
}
