import React, { useState, useRef } from 'react';
import {
  Upload,
  FileCheck2,
  AlertCircle,
  Loader2,
  Copy,
  Check,
  FileText,
  Image as ImageIcon,
  FileSpreadsheet,
} from 'lucide-react';

const ALLOWED_EXTS = ['.csv', '.xlsx', '.xls', '.pdf', '.png', '.jpg', '.jpeg', '.txt'];
const MAX_SIZE_BYTES = 10 * 1024 * 1024;

function formatBytes(bytes) {
  if (!bytes && bytes !== 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function fileIcon(ext) {
  if (['.png', '.jpg', '.jpeg'].includes(ext)) return ImageIcon;
  if (['.csv', '.xlsx', '.xls'].includes(ext)) return FileSpreadsheet;
  return FileText;
}

export default function FileUploadDropzone({
  title = 'Upload Evidence or Complaint File',
  subtitle = 'Supports CSV, XLSX, PDF, PNG/JPG (screenshots / QR images), and TXT (max 10 MB).',
  onUpload,
  uploadedFiles = [],
  renderFileAction,
}) {
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState('');
  const [latestUpload, setLatestUpload] = useState(null);
  const [copiedId, setCopiedId] = useState('');
  const inputRef = useRef(null);

  const validateAndUpload = async (file) => {
    if (!file) return;
    setError('');
    setLatestUpload(null);

    const lower = (file.name || '').toLowerCase();
    const ext = lower.includes('.') ? lower.slice(lower.lastIndexOf('.')) : '';
    if (!ALLOWED_EXTS.includes(ext)) {
      setError(`Unsupported file type "${ext || 'unknown'}". Allowed: CSV, XLSX, XLS, PDF, PNG, JPG/JPEG, TXT.`);
      return;
    }
    if (file.size > MAX_SIZE_BYTES) {
      setError(`File is too large (${formatBytes(file.size)}). Maximum allowed size is 10 MB.`);
      return;
    }

    setUploading(true);
    try {
      const res = await onUpload(file);
      if (res?.uploadedFile || res?.evidence) {
        setLatestUpload(res.uploadedFile || res.evidence);
      }
    } catch (err) {
      setError(err.message || 'File upload failed.');
    } finally {
      setUploading(false);
      if (inputRef.current) inputRef.current.value = '';
    }
  };

  const handleCopy = async (id, hash) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedId(id);
      setTimeout(() => setCopiedId(''), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-3">
      {/* Drag-and-Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const file = e.dataTransfer?.files?.[0];
          validateAndUpload(file);
        }}
        onClick={() => !uploading && inputRef.current?.click()}
        className={`cursor-pointer rounded-xl border-2 border-dashed p-5 text-center transition-all ${
          dragging
            ? 'border-blue-500 bg-blue-50 dark:bg-blue-500/15'
            : 'border-slate-300 dark:border-[#243E6B] bg-slate-50/70 dark:bg-[#0D1A30] hover:border-blue-400 dark:hover:border-cyan-400/60'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept={ALLOWED_EXTS.join(',')}
          onChange={(e) => validateAndUpload(e.target.files?.[0])}
          className="hidden"
          disabled={uploading}
        />
        <div className="flex flex-col items-center gap-1.5">
          {uploading ? (
            <Loader2 className="w-7 h-7 text-blue-600 dark:text-cyan-400 animate-spin" />
          ) : (
            <Upload className="w-7 h-7 text-blue-600 dark:text-cyan-400" />
          )}
          <div className="text-xs font-semibold text-slate-900 dark:text-white">
            {uploading ? 'Validating, hashing (SHA-256) & uploading...' : title}
          </div>
          <p className="text-[11px] text-slate-500 dark:text-slate-400">{subtitle}</p>
          <span className="mt-1 inline-flex items-center px-3 py-1 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold">
            Drag &amp; Drop or Browse File
          </span>
        </div>
      </div>

      {/* Validation / Upload Error */}
      {error && (
        <div className="rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {/* Latest Upload Confirmation */}
      {latestUpload && (
        <div className="rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 p-3 text-xs space-y-1">
          <div className="flex items-center justify-between gap-2 text-emerald-800 dark:text-emerald-300 font-semibold">
            <span className="flex items-center gap-1.5">
              <FileCheck2 className="w-4 h-4 shrink-0" />
              Uploaded &amp; Hashed: {latestUpload.original_filename}
            </span>
            <span className="font-mono text-[10px]">{formatBytes(latestUpload.size_bytes)}</span>
          </div>
          <div className="text-[11px] text-emerald-700 dark:text-emerald-200/80 font-mono break-all">
            SHA-256: {latestUpload.sha256_hash}
          </div>
        </div>
      )}

      {/* Uploaded Files Audit List */}
      {uploadedFiles.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Stored Files ({uploadedFiles.length})
          </div>
          <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
            {uploadedFiles.map((f) => {
              const Icon = fileIcon(f.file_ext);
              return (
                <div key={f.id} className="soc-subcard p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <Icon className="w-4 h-4 text-blue-600 dark:text-cyan-400 shrink-0 mt-0.5" />
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-white truncate">
                          {f.original_filename}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30 font-semibold uppercase">
                          {f.status}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap gap-3">
                        <span>{formatBytes(f.size_bytes)}</span>
                        <span>{new Date(f.uploaded_at).toLocaleString()}</span>
                      </div>
                      <div className="flex items-center gap-1.5 text-[10px] font-mono text-blue-700 dark:text-cyan-300 break-all">
                        <span>SHA-256: {f.sha256_hash}</span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCopy(f.id, f.sha256_hash);
                          }}
                          className="p-0.5 hover:text-blue-500 shrink-0"
                          title="Copy SHA-256 hash"
                        >
                          {copiedId === f.id ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                        </button>
                      </div>
                    </div>
                  </div>
                  {renderFileAction && <div className="shrink-0">{renderFileAction(f)}</div>}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
