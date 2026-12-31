import { StatusCode } from '../../constants.ts';
import { t } from '../../utils/i18n.ts';
import { isCodeName, isShadowedPath } from '../../utils/safe-path.ts';
import { FileError, appendLine, codeGrantFor, createFile, makeDir, moveEntry, removeEntry, statEntry, writeAtomic } from '../../services/files.ts';
import { addAdmin, approveRejected, APPROVE_PREFIX_LEN, changeRole, listAdmins, removeAdmin } from '../../services/admins.ts';
import { can, canManage, type Capability } from '../../services/roles.ts';
import { safeEqual } from '../../services/auth.ts';
import { setMaintenance } from '../../runtime/maintenance.ts';
import { deleteCommentById } from '../../services/comments.ts';
import { InputError, decodeParts, decodeInput, parentOf, baseName, join, enc, L, send, type Ctx, done, recordWrite, actorLabel, recordAdminAudit } from './ui.ts';

/** True when any segment of `rel` is a code name (`+x`, `.styles.*`, `.matchers.*`). */
const hasCodeName = (rel: string) => rel.split('/').some(isCodeName);

const APPEND_MAX_EXISTING = 8 * 1024 * 1024;

/** Capability each `do/<action>` needs. Unknown actions answer 404 before any capability check. */
const ACTION_CAP: Readonly<Record<string, Capability>> = {
  write: 'files.write',
  append: 'files.write',
  mkfile: 'files.write',
  mkdir: 'files.write',
  mv: 'files.delete',
  rm: 'files.delete',
  maintenance: 'maintenance.toggle',
  uadd: 'users.manage',
  udel: 'users.manage',
  uapprove: 'users.manage',
  urole: 'users.manage',
  cdel: 'comments.moderate',
};

export async function doAction(c: Ctx, action: string | undefined, pathParts: string[], rawInput: string): Promise<void> {
  if (action === undefined || !Object.hasOwn(ACTION_CAP, action)) return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
  if (!can(c.principal, ACTION_CAP[action])) return send(c.socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, t('err_no_permission'));
  const rel = action === 'cdel' ? '' : decodeParts(pathParts);
  const ask = (key: string, ...args: Array<string | number>) =>
    send(c.socket, StatusCode.INPUT, L(t(key, ...args)));
  const redirect = (to: string) => send(c.socket, StatusCode.REDIRECT_TEMPORARY, to);
  const has = rawInput !== '';
  const value = () => decodeInput(rawInput);
  /** Content under public/admin would never be served: refuse to create it. */
  const noShadow = (target: string) => {
    if (isShadowedPath(target)) throw new FileError('FORBIDDEN');
  };
  const grant = codeGrantFor(c.principal);
  /**
   * Code names need a root grant: everyone else gets a 50 and the attempt is audited (path only).
   * The text only says "root only" or "switch off" (the latter to root, who already knows the setting).
   */
  const denyCode = (target: string) => {
    recordWrite(c, 'code-denied', target);
    return send(c.socket, StatusCode.PERMANENT_FAILURE, t(c.principal?.root ? 'err_code_off' : 'err_code_root_only'));
  };
  /**
   * Splits `<base name>\n<rest>` typed for a code file; undefined when the first line is not
   * exactly `name` (the confirmation).
   */
  const confirmed = (name: string): string | undefined => {
    const text = value();
    const nl = text.indexOf('\n');
    if (nl < 0 || text.slice(0, nl) !== name) return undefined;
    return text.slice(nl + 1);
  };
  const badConfirm = () => send(c.socket, StatusCode.BAD_REQUEST, L(t('err_code_confirm')));

  switch (action) {
    case 'write': {
      if (rel === '') throw new InputError('path');
      noShadow(rel);
      if (hasCodeName(rel)) {
        if (!grant) return denyCode(rel);
        if (!has) return ask('p_code_write', baseName(rel));
        const body = confirmed(baseName(rel));
        if (body === undefined) return badConfirm();
        await writeAtomic(rel, body, grant);
        recordWrite(c, 'code-write', rel);
        return redirect(`${c.base}/files/${enc(rel)}${done('write')}`);
      }
      if (!has) return ask('p_write');
      await writeAtomic(rel, value());
      recordWrite(c, 'write', rel);
      return redirect(`${c.base}/files/${enc(rel)}${done('write')}`);
    }
    case 'append': {
      if (rel === '') throw new InputError('path');
      noShadow(rel);
      const code = hasCodeName(rel);
      if (code && !grant) return denyCode(rel);
      if (!has) return ask(code ? 'p_code_append' : 'p_append', baseName(rel));
      let line = value();
      if (code) {
        const body = confirmed(baseName(rel));
        if (body === undefined) return badConfirm();
        line = body;
      }
      try {
        await appendLine(rel, line, APPEND_MAX_EXISTING, grant);
      } catch (error) {
        if (error instanceof FileError && error.code === 'BAD_PATH' && error.message === 'File too large') {
          return send(c.socket, StatusCode.BAD_REQUEST, t('too_big_edit'));
        }
        throw error;
      }
      recordWrite(c, code ? 'code-append' : 'append', rel);
      return redirect(`${c.base}/files/${enc(rel)}${done('append')}`);
    }
    case 'maintenance': {
      if (rel !== 'on' && rel !== 'off') throw new InputError('path');
      setMaintenance(rel === 'on');
      recordAdminAudit(c, 'maintenance', rel);
      return redirect(`${c.base}/maintenance${done('maint')}`);
    }
    case 'mkfile':
    case 'mkdir': {
      // Root is told here that a code name runs with the server privileges: typing it is the confirmation.
      if (!has) return ask(action === 'mkfile' ? (grant ? 'p_mkfile_root' : 'p_mkfile') : 'p_mkdir', rel || '');
      const name = value().replace(/^\/+/, '');
      const target = join(rel, name);
      noShadow(target);
      if (action === 'mkfile' && hasCodeName(target)) {
        if (!grant) return denyCode(target);
        // A single typed line (the name, after the warning in the prompt) creates it empty; an existing file is never touched.
        await createFile(target, grant);
        recordWrite(c, 'code-write', target);
        return redirect(`${c.base}/files/${enc(target)}${done('mkfile')}`);
      }
      if (action === 'mkfile') await createFile(target);
      else await makeDir(target);
      recordWrite(c, action, target);
      return redirect(`${c.base}/files/${enc(target)}${action === 'mkfile' ? '' : '/'}${done(action)}`);
    }
    case 'mv': {
      if (rel === '') throw new InputError('path');
      const srcCode = hasCodeName(rel);
      if (srcCode && !grant) return denyCode(rel);
      if (!has) return ask(srcCode ? 'p_code_mv' : 'p_mv', baseName(rel));
      // A typed `<name>\n<dest>` is the code confirmation; plain input is the destination.
      const typed = confirmed(baseName(rel));
      const dest = (typed ?? value()).replace(/^\/+/, '');
      const code = srcCode || hasCodeName(dest);
      if (code && !grant) return denyCode(`${rel} -> ${dest}`);
      if (code && typed === undefined) return badConfirm();
      noShadow(dest);
      await moveEntry(rel, dest, grant);
      const st = await statEntry(dest, grant);
      recordWrite(c, code ? 'code-move' : 'mv', `${rel} -> ${dest}`);
      return redirect(`${c.base}/files/${enc(dest)}${st?.isDir ? '/' : ''}${done('mv')}`);
    }
    case 'rm': {
      if (rel === '') throw new InputError('path');
      const name = baseName(rel);
      const code = hasCodeName(rel);
      if (code && !grant) return denyCode(rel);
      if (!has) return ask(code ? 'p_code_rm' : 'p_rm', name);
      if (value() !== name) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      await removeEntry(rel, grant);
      recordWrite(c, code ? 'code-delete' : 'rm', rel);
      return redirect(`${c.base}/files/${enc(parentOf(rel))}${done('rm')}`);
    }
    case 'uadd': {
      if (!has) return ask('p_uadd');
      const [fp = '', role = '', ...words] = value().trim().split(/\s+/);
      const entry = await addAdmin(fp, words.join(' '), role, await actorLabel(c), c.principal);
      recordAdminAudit(c, 'admin-add', `${entry.label} ${entry.role}`);
      return redirect(`${c.base}/users${done('uadd')}`);
    }
    case 'udel': {
      const id = pathParts[0] ?? '';
      if (!/^[0-9a-f]{24}$/i.test(id)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      const entry = (await listAdmins()).find((a) => a.id === id);
      if (!entry) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      if (c.fingerprint && safeEqual(entry.fingerprint, c.fingerprint)) {
        return send(c.socket, StatusCode.BAD_REQUEST, t('err_admin_self'));
      }
      if (!canManage(c.principal, entry.role)) return send(c.socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, t('err_no_permission'));
      if (!has) return ask('p_udel', entry.label);
      if (value() !== entry.label) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      await removeAdmin(id, c.principal);
      recordAdminAudit(c, 'admin-remove', entry.label);
      return redirect(`${c.base}/users${done('udel')}`);
    }
    case 'urole': {
      const id = pathParts[0] ?? '';
      if (!/^[0-9a-f]{24}$/i.test(id)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      const entry = (await listAdmins()).find((a) => a.id === id);
      if (!entry) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      if (c.fingerprint && safeEqual(entry.fingerprint, c.fingerprint)) {
        return send(c.socket, StatusCode.BAD_REQUEST, t('err_admin_self_role'));
      }
      if (!canManage(c.principal, entry.role)) return send(c.socket, StatusCode.CERTIFICATE_NOT_AUTHORISED, t('err_no_permission'));
      if (!has) return ask('p_urole', entry.label);
      const updated = await changeRole(id, value().trim(), c.principal);
      recordAdminAudit(c, 'admin-role', `${updated.label} ${updated.role}`);
      return redirect(`${c.base}/users${done('urole')}`);
    }
    case 'uapprove': {
      const prefix = (pathParts[0] ?? '').toUpperCase();
      if (!new RegExp(`^[0-9A-F]{${APPROVE_PREFIX_LEN}}$`).test(prefix)) return send(c.socket, StatusCode.BAD_REQUEST, t('err_bad'));
      if (!has) return ask('p_uapprove', prefix);
      const [typed = '', role = '', ...words] = value().trim().split(/\s+/);
      if (typed.toUpperCase() !== prefix) return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      const entry = await approveRejected(prefix, words.join(' '), role, await actorLabel(c), c.principal);
      recordAdminAudit(c, 'admin-approve', `${entry.label} ${entry.role}`);
      return redirect(`${c.base}/users${done('uapprove')}`);
    }
    case 'cdel': {
      const id = pathParts[0] ?? '';
      if (!has) return ask('p_cdel');
      if (value().trim().toLowerCase() !== 'yes') return send(c.socket, StatusCode.BAD_REQUEST, t('confirm_mismatch'));
      const ok = await deleteCommentById(id);
      if (!ok) return send(c.socket, StatusCode.NOT_FOUND, t('err_notfound'));
      recordWrite(c, 'comment-delete', id.slice(0, 24));
      return redirect(`${c.base}/comments${done('cdel')}`);
    }
    default:
      return send(c.socket, StatusCode.NOT_FOUND, 'Not Found');
  }
}
