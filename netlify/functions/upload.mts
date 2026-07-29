import { unzipSync } from "fflate";

const PAGE_SIZE = 16_384n;

type AlignmentIssue = {
  p_align: number;
  p_offset: number;
  p_vaddr: number;
};

function readUnsigned(
  view: DataView,
  offset: number,
  byteLength: 2 | 4 | 8,
  littleEndian: boolean,
): bigint {
  if (byteLength === 2) {
    return BigInt(view.getUint16(offset, littleEndian));
  }

  if (byteLength === 4) {
    return BigInt(view.getUint32(offset, littleEndian));
  }

  return view.getBigUint64(offset, littleEndian);
}

function toSafeNumber(value: bigint): number {
  return value > BigInt(Number.MAX_SAFE_INTEGER)
    ? Number.MAX_SAFE_INTEGER
    : Number(value);
}

function checkSoAlignment(bytes: Uint8Array): AlignmentIssue[] {
  if (
    bytes.length < 52 ||
    bytes[0] !== 0x7f ||
    bytes[1] !== 0x45 ||
    bytes[2] !== 0x4c ||
    bytes[3] !== 0x46
  ) {
    throw new Error("File is not a valid ELF binary");
  }

  const elfClass = bytes[4];
  const dataEncoding = bytes[5];
  const littleEndian = dataEncoding === 1;

  if ((elfClass !== 1 && elfClass !== 2) || (dataEncoding !== 1 && dataEncoding !== 2)) {
    throw new Error("Unsupported ELF format");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const is64Bit = elfClass === 2;
  const programHeaderOffset = readUnsigned(
    view,
    is64Bit ? 32 : 28,
    is64Bit ? 8 : 4,
    littleEndian,
  );
  const programHeaderEntrySize = Number(
    readUnsigned(view, is64Bit ? 54 : 42, 2, littleEndian),
  );
  const programHeaderCount = Number(
    readUnsigned(view, is64Bit ? 56 : 44, 2, littleEndian),
  );
  const minimumEntrySize = is64Bit ? 56 : 32;

  if (programHeaderEntrySize < minimumEntrySize) {
    throw new Error("Invalid ELF program header size");
  }

  const issues: AlignmentIssue[] = [];

  for (let index = 0; index < programHeaderCount; index += 1) {
    const headerOffset = Number(programHeaderOffset) + index * programHeaderEntrySize;

    if (headerOffset + minimumEntrySize > bytes.byteLength) {
      throw new Error("ELF program header is outside the file");
    }

    const segmentType = Number(readUnsigned(view, headerOffset, 4, littleEndian));
    if (segmentType !== 1) {
      continue;
    }

    const fileOffset = readUnsigned(
      view,
      headerOffset + (is64Bit ? 8 : 4),
      is64Bit ? 8 : 4,
      littleEndian,
    );
    const virtualAddress = readUnsigned(
      view,
      headerOffset + (is64Bit ? 16 : 8),
      is64Bit ? 8 : 4,
      littleEndian,
    );
    const alignment = readUnsigned(
      view,
      headerOffset + (is64Bit ? 48 : 28),
      is64Bit ? 8 : 4,
      littleEndian,
    );
    const isAligned =
      alignment >= PAGE_SIZE ||
      (fileOffset % PAGE_SIZE === 0n && virtualAddress % PAGE_SIZE === 0n);

    if (!isAligned) {
      issues.push({
        p_align: toSafeNumber(alignment),
        p_offset: toSafeNumber(fileOffset),
        p_vaddr: toSafeNumber(virtualAddress),
      });
    }
  }

  return issues;
}

export default async (request: Request) => {
  try {
    const formData = await request.formData();
    const apk = formData.get("apk");

    if (!(apk instanceof File) || !apk.name.toLowerCase().endsWith(".apk")) {
      return Response.json({ error: "Invalid or missing APK" }, { status: 400 });
    }

    const archive = unzipSync(new Uint8Array(await apk.arrayBuffer()), {
      filter: (entry) => entry.name.startsWith("lib/") && entry.name.endsWith(".so"),
    });
    const soChecks = Object.entries(archive).map(([so, bytes]) => {
      try {
        return { so, issues: checkSoAlignment(bytes) };
      } catch (error) {
        return {
          so,
          issues: [],
          error: error instanceof Error ? error.message : "Unable to inspect ELF binary",
        };
      }
    });
    const hasIssues = soChecks.some(
      (check) => check.issues.length > 0 || "error" in check,
    );

    return Response.json({
      zipalign: null,
      so_checks: soChecks,
      summary: {
        so_ok: !hasIssues,
        RESULT: hasIssues ? "❌ Not 16KB Compliant" : "✅ 16KB Page Compliant",
      },
    });
  } catch {
    return Response.json({ error: "Invalid APK file" }, { status: 400 });
  }
};

export const config = {
  path: "/upload",
  method: "POST",
};

