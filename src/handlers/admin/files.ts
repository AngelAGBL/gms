import { StatusCode } from '../../constants.ts';
import { getMimeType } from '../../utils/mime.ts';
import { t } from '../../utils/i18n.ts';
import { isCodeName, isShadowedPath } from '../../utils/safe-path.ts';
import { can } from '../../services/roles.ts';
import { FileError, codeGrantFor, listDir, openDownload, readFileLimited, statEntry } from '../../services/files.ts';
import { parentOf, join, enc, L, fenceSafe, isText, send, page, type Ctx, flashLines, formatSize, icon, breadcrumbs, sec, navLinks, head } from './ui.ts';

const VIEW_LIMIT = 64 * 1024;

const VIEW_RAW_LIMIT = 1024 * 1024;

const hasCodeName = (rel: string) => rel.split('/').some(isCodeName);
export async function filesPage(c: Ctx, rel: string, input = ''): Promise<void> {
  const st = await statEntry(rel, codeGrantFor(c.principal));
  const p = enc(rel);
  if (!st) {
    return page(c.socket, [
      ...head(c, L(t('missing', rel))),
      '',
      ...(isShadowedPath(rel) ? [`⚠ ${t('shadow_warn')}`, ''] : []),
      ...breadcrumbs(c, parentOf(rel)),
      ...sec('sec_actions'),
      ...(isShadowedPath(rel) || !can(c.principal, 'files.write') || (hasCodeName(rel) && !codeGrantFor(c.principal))
        ? []
        : [`=> ${c.base}/do/write/${p} ➕ ${t('create_here')}`]),
      ...navLinks(c),
    ]);
  }
  return st.isDir ? dirPage(c, rel, st.mtime, input) : filePage(c, rel, st, input);
}

async function dirPage(c: Ctx, dir: string, mtime: Date, input: string): Promise<void> {
  const entries = await listDir(dir, codeGrantFor(c.principal));
  const dirs = entries.filter((e) => e.isDir).length;
  const shadowWarn = isShadowedPath(dir) || (dir === '' && entries.some((e) => isShadowedPath(e.name)));
  const lines = [
    ...head(c, L(t('dir_title', dir))),
    '',
    ...flashLines(input),
    ...(shadowWarn ? [`⚠ ${t('shadow_warn')}`, ''] : []),
    ...breadcrumbs(c, dir),
    ...sec('sec_info'),
    `* ${t('modified', mtime.toISOString())}`,
    `* ${t('counts', dirs, entries.length - dirs)}`,
    ...sec('sec_actions'),
    ...(can(c.principal, 'files.write')
      ? [`=> ${c.base}/do/mkfile/${enc(dir)} ➕ ${t('new_file')}`, `=> ${c.base}/do/mkdir/${enc(dir)} 📁 ${t('new_dir')}`]
      : []),
    ...(codeGrantFor(c.principal) ? [`=> ${c.base}/do/mkfile/${enc(dir)} ⚙ ${t('new_code_file')}`] : []),
    ...(dir === '' && can(c.principal, 'backup.create') ? [`=> ${c.base}/backup 💾 ${t('backup')}`] : []),
    ...(dir === '' && can(c.principal, 'import.apply') ? [`=> ${c.base}/import 📥 ${t('import')}`] : []),
    ...sec('sec_contents'),
    '',
  ];
  if (entries.length === 0) lines.push(t('empty_dir'));
  for (const e of entries) {
    const p = enc(join(dir, e.name));
    const name = L(e.name);
    const mark = (dir === '' && isShadowedPath(e.name) ? ` ${t('shadowed')}` : '') + (isCodeName(e.name) ? ` ${t('code_mark')}` : '');
    if (e.isDir) lines.push(`=> ${c.base}/files/${p}/ ${icon(e.name, true)} ${name}/${mark}`);
    else lines.push(`=> ${c.base}/files/${p} ${icon(e.name, false)} ${name} (${formatSize(e.size)})${mark}`);
  }
  lines.push(...navLinks(c));
  page(c.socket, lines);
}

async function filePage(c: Ctx, rel: string, st: { size: number; mtime: Date }, input: string): Promise<void> {
  const p = enc(rel);
  const grant = codeGrantFor(c.principal);
  const isCode = rel.split('/').some(isCodeName);
  const lines = [
    ...head(c, L(t('file_title', rel))),
    '',
    ...flashLines(input),
    ...(isShadowedPath(rel) ? [`⚠ ${t('shadow_warn')}`, ''] : []),
    ...(isCode ? [t('code_warn'), ''] : []),
    ...breadcrumbs(c, parentOf(rel)),
    ...sec('sec_info'),
    `* ${t('size_line', formatSize(st.size), st.size)}`,
    `* ${t('modified', st.mtime.toISOString())}`,
    `* ${t('type_line', getMimeType(rel))}`,
    ...sec('sec_content'),
  ];
  if (st.size <= VIEW_LIMIT) {
    const { data } = await readFileLimited(rel, VIEW_LIMIT, grant);
    if (isText(data)) lines.push('```', fenceSafe(data.toString('utf-8')), '```');
    else lines.push(t('binary_or_big', VIEW_LIMIT));
  } else {
    lines.push(t('binary_or_big', VIEW_LIMIT));
  }
  lines.push(...sec('sec_actions'));
  lines.push(
    ...(can(c.principal, 'files.write')
      ? [`=> ${c.base}/do/write/${p} ✏ ${t('replace')}`, `=> ${c.base}/do/append/${p} ➕ ${t('append')}`]
      : []),
    ...(can(c.principal, 'files.delete')
      ? [`=> ${c.base}/do/mv/${p} ↪ ${t('rename')}`, `=> ${c.base}/do/rm/${p} 🗑 ${t('delete')}`]
      : []),
    `=> ${c.base}/view/${p} 👁 ${t('view_raw')}`,
    ...(isShadowedPath(rel) ? [] : [`=> /${p} 🌐 ${t('open_site')}`]),
    '',
    t('view_dl_note')
  );
  lines.push(...navLinks(c));
  page(c.socket, lines);
}

/**
 * Raw file content. Valid UTF-8 text up to VIEW_RAW_LIMIT is sent as text/plain with control
 * characters stripped. Anything else is streamed byte-exact; text/* and unknown types are
 * sent as application/octet-stream so a terminal client never interprets escape bytes.
 */
export async function viewRaw(c: Ctx, rel: string): Promise<void> {
  if (rel === '') return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
  const grant = codeGrantFor(c.principal);
  const st = await statEntry(rel, grant);
  if (!st) throw new FileError('NOT_FOUND');
  if (st.isDir) throw new FileError('IS_DIR');
  if (st.size <= VIEW_RAW_LIMIT) {
    const { data } = await readFileLimited(rel, VIEW_RAW_LIMIT, grant);
    if (isText(data)) {
      send(c.socket, StatusCode.SUCCESS, 'text/plain; charset=utf-8');
      c.socket.write(data.toString('utf-8').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, ''));
      return;
    }
  }
  const { stream } = await openDownload(rel, grant);
  const mime = getMimeType(rel);
  send(c.socket, StatusCode.SUCCESS, mime.startsWith('text/') || !mime ? 'application/octet-stream' : mime);
  await new Promise<void>((resolve) => {
    stream.on('error', () => {
      c.socket.destroy();
      resolve();
    });
    stream.on('end', () => resolve());
    c.socket.once('close', () => {
      stream.destroy();
      resolve();
    });
    stream.pipe(c.socket, { end: false });
  });
}
