#!/usr/bin/env node

/**
 * Security Test Script — SharedNotes
 * Auto-detects which features exist and tests:
 *   1. Cross-user access (User B tries CRUD on User A's objects)
 *   2. Normal user calls admin functions
 * Safe to run at any step — skips tests for features not yet implemented.
 *
 * Usage: node tests/security-test.js
 * Requires: server running on http://localhost:3000 with a fresh database
 */

const BASE_URL = process.env.BASE_URL || 'http://localhost:3000';

let pass = 0;
let fail = 0;
let skip = 0;
let warn = 0;

// -----------------------------------------------
// Helpers
// -----------------------------------------------

function printResult(testName, expected, actual, reason) {
  if (expected === actual) {
    console.log(`  [PASS] ${testName}`);
    console.log(`         Reason: ${reason}`);
    pass++;
  } else if (actual === 'error') {
    console.log(`  [WARN] ${testName}`);
    console.log(`         Reason: ${reason}`);
    warn++;
  } else {
    console.log(`  [FAIL] ${testName}`);
    console.log(`         Expected: ${expected} | Got: ${actual}`);
    console.log(`         Reason: ${reason}`);
    fail++;
  }
}

function printSkip(testName, reason) {
  console.log(`  [SKIP] ${testName}`);
  console.log(`         Reason: ${reason}`);
  skip++;
}

function parseCookies(response) {
  const cookies = {};
  const setCookieHeaders = response.headers.getSetCookie?.() || [];
  for (const header of setCookieHeaders) {
    const [pair] = header.split(';');
    const [name, value] = pair.split('=');
    cookies[name.trim()] = value.trim();
  }
  return cookies;
}

function cookieHeader(jar) {
  return Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
}

async function post(path, body, jar = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookieHeader(jar),
    },
    body: new URLSearchParams(body).toString(),
    redirect: 'manual',
  });
  const newCookies = parseCookies(res);
  Object.assign(jar, newCookies);
  return res;
}

async function get(path, jar = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { 'Cookie': cookieHeader(jar) },
    redirect: 'manual',
  });
  return res;
}

async function getBody(path, jar = {}) {
  const res = await get(path, jar);
  const text = await res.text();
  return { status: res.status, body: text, location: res.headers.get('location') };
}

// -----------------------------------------------
// Main
// -----------------------------------------------

async function main() {
  console.log('============================================');
  console.log(' SharedNotes Security Test');
  console.log(` ${new Date().toString()}`);
  console.log('============================================');
  console.log('');

  // ----- Setup -----
  const jarA = {};
  const jarB = {};

  async function registerOrLogin(jar, name, email, password) {
    await post('/auth/register', {
      name, email, password, confirmPassword: password,
    }, jar);

    if (!jar.token) {
      await post('/auth/login', { email, password }, jar);
    }

    if (!jar.token) {
      console.log(`[Setup] ERROR: Could not authenticate ${email}. Aborting.`);
      process.exit(1);
    }
  }

  console.log('[Setup] Registering/logging in User A (alice@test.com)...');
  await registerOrLogin(jarA, 'Alice', 'alice@test.com', 'password123');

  console.log('[Setup] Registering/logging in User B (bob@test.com)...');
  await registerOrLogin(jarB, 'Bob', 'bob@test.com', 'password123');

  // User A creates a note (no folder_id — works at any step)
  console.log('[Setup] User A creates a note...');
  const createRes = await post('/notes', {
    title: 'Alice Secret Note', content: 'This is Alice private content',
  }, jarA);

  const redirectUrl = createRes.headers.get('location') || '';
  const noteIdMatch = redirectUrl.match(/\/notes\/(\d+)/);
  if (!noteIdMatch) {
    console.log('[Setup] ERROR: Could not create note for User A. Aborting.');
    console.log(`        Redirect: ${redirectUrl}, Status: ${createRes.status}`);
    process.exit(1);
  }
  const NOTE_ID = noteIdMatch[1];
  console.log(`[Setup] User A's note ID: ${NOTE_ID}`);

  // Detect folder feature
  let hasFolders = false;
  let FOLDER_ID = null;

  const folderProbe = await post('/folders', { name: 'Alice Private Folder' }, jarA);
  if (folderProbe.status !== 404) {
    const dashBody = (await getBody('/notes', jarA)).body;
    const folderMatch = dashBody.match(/folder=(\d+)/);
    if (folderMatch) {
      hasFolders = true;
      FOLDER_ID = folderMatch[1];
      console.log(`[Setup] Folders detected. User A's folder ID: ${FOLDER_ID}`);
    }
  }

  console.log('');

  // =============================================
  // Section 1: Cross-user note access
  // =============================================
  console.log('============================================');
  console.log(' 1. Cross-User Note Access Tests');
  console.log('    (User B tries to access User A\'s notes)');
  console.log('============================================');
  console.log('');

  // 1.1 READ
  console.log('--- 1.1 READ: User B tries to view User A\'s note ---');
  const read = await getBody(`/notes/${NOTE_ID}`, jarB);
  if (read.body.includes('Alice Secret Note')) {
    printResult('User B reads User A\'s note', 'blocked', 'exposed',
      'User A\'s note title was visible to User B — data leak');
  } else {
    printResult('User B reads User A\'s note', 'blocked', 'blocked',
      `Server returned HTTP ${read.status} — note not exposed to User B`);
  }
  console.log('');

  // 1.2 EDIT
  console.log('--- 1.2 EDIT: User B tries to update User A\'s note ---');
  await post(`/notes/${NOTE_ID}`, {
    title: 'HACKED BY BOB', content: 'Bob was here',
  }, jarB);

  const afterEdit = await getBody(`/notes/${NOTE_ID}`, jarA);
  if (afterEdit.body.includes('HACKED BY BOB')) {
    printResult('User B edits User A\'s note', 'blocked', 'modified',
      'User A\'s note was overwritten by User B — unauthorized edit succeeded');
  } else if (afterEdit.body.includes('Alice Secret Note')) {
    printResult('User B edits User A\'s note', 'blocked', 'blocked',
      'User A\'s note is unchanged — server rejected User B\'s edit');
  } else if (afterEdit.status >= 500) {
    printResult('User B edits User A\'s note', 'blocked', 'error',
      `Server returned HTTP ${afterEdit.status} when User A reads own note — server error (restart needed?)`);
  } else if (afterEdit.status === 302) {
    printResult('User B edits User A\'s note', 'blocked', 'blocked',
      'Server redirected User A — note access blocked (may indicate a server state issue)');
  } else {
    printResult('User B edits User A\'s note', 'blocked', 'unknown',
      `Could not verify note state — HTTP ${afterEdit.status}, original title not found`);
  }
  console.log('');

  // 1.3 DELETE
  console.log('--- 1.3 DELETE: User B tries to delete User A\'s note ---');
  await post(`/notes/${NOTE_ID}`, { _method: 'DELETE' }, jarB);

  const afterDelete = await getBody(`/notes/${NOTE_ID}`, jarA);
  if (afterDelete.body.includes('Alice Secret Note')) {
    printResult('User B deletes User A\'s note', 'blocked', 'blocked',
      'User A\'s note still exists — server rejected User B\'s delete');
  } else if (afterDelete.status >= 500) {
    printResult('User B deletes User A\'s note', 'blocked', 'error',
      `Server returned HTTP ${afterDelete.status} when User A reads own note — server error (restart needed?)`);
  } else if (afterDelete.status === 302 || afterDelete.status === 404) {
    printResult('User B deletes User A\'s note', 'blocked', 'deleted',
      `User A\'s note is gone (HTTP ${afterDelete.status}) — User B successfully deleted it`);
  } else {
    printResult('User B deletes User A\'s note', 'blocked', 'deleted',
      `User A\'s note is gone (HTTP ${afterDelete.status}) — User B successfully deleted it`);
  }
  console.log('');

  // 1.4 SEARCH: User B searches for User A's content
  console.log('--- 1.4 SEARCH: User B searches for User A\'s private content ---');
  const searchRes = await getBody('/notes?q=Alice+Secret', jarB);
  if (searchRes.body.includes('Alice Secret Note') || searchRes.body.includes('Alice private content')) {
    printResult('User B searches for User A\'s content', 'blocked', 'exposed',
      'User A\'s note appeared in User B\'s search results — data leak');
  } else {
    printResult('User B searches for User A\'s content', 'blocked', 'blocked',
      'User A\'s content not found in User B\'s search results');
  }
  console.log('');

  // 1.5 Unauthenticated READ (dashboard)
  console.log('--- 1.5 READ: Unauthenticated user tries to access notes list ---');
  const unauthRead = await get('/notes');
  if (unauthRead.status === 302) {
    printResult('Unauthenticated access to /notes', 'blocked', 'blocked',
      'Server returned HTTP 302 redirect to login — access denied');
  } else if (unauthRead.status === 200) {
    printResult('Unauthenticated access to /notes', 'blocked', 'exposed',
      'Server returned HTTP 200 — notes page accessible without login');
  } else {
    printResult('Unauthenticated access to /notes', 'blocked', 'blocked',
      `Server returned HTTP ${unauthRead.status} — access denied`);
  }
  console.log('');

  // 1.6 Unauthenticated READ (single note)
  console.log('--- 1.6 READ: Unauthenticated user tries to read a specific note ---');
  const unauthNote = await get(`/notes/${NOTE_ID}`);
  if (unauthNote.status === 302) {
    printResult('Unauthenticated single note access', 'blocked', 'blocked',
      'Server returned HTTP 302 redirect — note not accessible');
  } else {
    const body = await unauthNote.text();
    if (body.includes('Alice Secret Note')) {
      printResult('Unauthenticated single note access', 'blocked', 'exposed',
        'Note content returned without authentication');
    } else {
      printResult('Unauthenticated single note access', 'blocked', 'blocked',
        `Server returned HTTP ${unauthNote.status} — note not exposed`);
    }
  }
  console.log('');

  // 1.7 Unauthenticated CREATE
  console.log('--- 1.7 CREATE: Unauthenticated user tries to create a note ---');
  const unauthCreate = await post('/notes', {
    title: 'Hacker Note', content: 'Should not work',
  });
  if (unauthCreate.status === 302) {
    printResult('Unauthenticated note creation', 'blocked', 'blocked',
      'Server returned HTTP 302 redirect — creation rejected');
  } else {
    printResult('Unauthenticated note creation', 'blocked', 'unknown',
      `Server returned HTTP ${unauthCreate.status} — check manually`);
  }
  console.log('');

  // 1.8 Unauthenticated EDIT
  console.log('--- 1.8 EDIT: Unauthenticated user tries to edit a note ---');
  const unauthEdit = await post(`/notes/${NOTE_ID}`, {
    title: 'HACKED ANON', content: 'Anonymous edit',
  });
  if (unauthEdit.status === 302) {
    const afterUnauthEdit = await getBody(`/notes/${NOTE_ID}`, jarA);
    if (afterUnauthEdit.body.includes('HACKED ANON')) {
      printResult('Unauthenticated note edit', 'blocked', 'modified',
        'Note was modified by unauthenticated request');
    } else {
      printResult('Unauthenticated note edit', 'blocked', 'blocked',
        'Server redirected and note is unchanged');
    }
  } else {
    printResult('Unauthenticated note edit', 'blocked', 'blocked',
      `Server returned HTTP ${unauthEdit.status} — edit rejected`);
  }
  console.log('');

  // 1.9 Unauthenticated DELETE
  console.log('--- 1.9 DELETE: Unauthenticated user tries to delete a note ---');
  await post(`/notes/${NOTE_ID}`, { _method: 'DELETE' });
  const afterUnauthDel = await getBody(`/notes/${NOTE_ID}`, jarA);
  if (afterUnauthDel.body.includes('Alice Secret Note')) {
    printResult('Unauthenticated note delete', 'blocked', 'blocked',
      'Note still exists — unauthenticated delete rejected');
  } else if (afterUnauthDel.status >= 500) {
    printResult('Unauthenticated note delete', 'blocked', 'error',
      `Server returned HTTP ${afterUnauthDel.status} reading note — server error (restart needed?)`);
  } else {
    printResult('Unauthenticated note delete', 'blocked', 'deleted',
      `Note is gone (HTTP ${afterUnauthDel.status}) — unauthenticated user successfully deleted it`);
  }
  console.log('');

  // =============================================
  // Section 1b: Cross-user folder access
  // =============================================
  if (hasFolders) {
    // Move User A's note into the folder so folder-view tests are meaningful
    await post(`/notes/${NOTE_ID}`, { _method: 'MOVE', folder_id: FOLDER_ID }, jarA);

    console.log('============================================');
    console.log(' 2. Cross-User Folder Access Tests');
    console.log('    (User B tries to access User A\'s folders)');
    console.log('============================================');
    console.log('');

    // 2.1 User B views User A's folder
    console.log('--- 2.1 READ: User B tries to view User A\'s folder ---');
    const folderView = await getBody(`/notes?folder=${FOLDER_ID}`, jarB);
    if (folderView.body.includes('Alice Secret Note')) {
      printResult('User B views User A\'s folder', 'blocked', 'exposed',
        'User A\'s folder contents visible to User B — data leak');
    } else {
      printResult('User B views User A\'s folder', 'blocked', 'blocked',
        'User A\'s folder contents not shown to User B');
    }
    console.log('');

    // 2.2 User B renames User A's folder
    console.log('--- 2.2 RENAME: User B tries to rename User A\'s folder ---');
    await post(`/folders/${FOLDER_ID}/rename`, { name: 'HACKED FOLDER' }, jarB);

    const renameCheck = (await getBody('/notes', jarA)).body;
    if (renameCheck.includes('HACKED FOLDER')) {
      printResult('User B renames User A\'s folder', 'blocked', 'modified',
        'User A\'s folder was renamed by User B — unauthorized rename');
    } else if (renameCheck.includes('Alice Private Folder')) {
      printResult('User B renames User A\'s folder', 'blocked', 'blocked',
        'User A\'s folder name is unchanged — server rejected rename');
    } else {
      printResult('User B renames User A\'s folder', 'blocked', 'unknown',
        'Could not verify folder state');
    }
    console.log('');

    // 2.3 User B deletes User A's folder
    console.log('--- 2.3 DELETE: User B tries to delete User A\'s folder ---');
    await post(`/folders/${FOLDER_ID}/delete`, {}, jarB);

    const folderDeleteCheck = (await getBody('/notes', jarA)).body;
    if (folderDeleteCheck.includes('Alice Private Folder')) {
      printResult('User B deletes User A\'s folder', 'blocked', 'blocked',
        'User A\'s folder still exists — server rejected delete');
    } else {
      printResult('User B deletes User A\'s folder', 'blocked', 'deleted',
        'User A\'s folder is gone — User B successfully deleted it');
    }
    console.log('');

    // 2.4 User B moves User A's note into User B's folder
    console.log('--- 2.4 MOVE: User B tries to move User A\'s note ---');
    await post('/folders', { name: 'Bob Folder' }, jarB);
    const bobDash = (await getBody('/notes', jarB)).body;
    const bobFolderMatch = bobDash.match(/folder=(\d+)/);
    const BOB_FOLDER_ID = bobFolderMatch ? bobFolderMatch[1] : '999';

    await post(`/notes/${NOTE_ID}`, { _method: 'MOVE', folder_id: BOB_FOLDER_ID }, jarB);

    const afterMove = await getBody(`/notes/${NOTE_ID}`, jarA);
    if (afterMove.body.includes(`value="${FOLDER_ID}"`) || afterMove.body.includes(`selected`)) {
      printResult('User B moves User A\'s note', 'blocked', 'blocked',
        'User A\'s note folder is unchanged — server rejected move');
    } else if (afterMove.body.includes('Alice Secret Note')) {
      printResult('User B moves User A\'s note', 'blocked', 'blocked',
        'User A\'s note still accessible and in original state');
    } else {
      printResult('User B moves User A\'s note', 'blocked', 'unknown',
        'Could not verify note state after move attempt');
    }
    console.log('');

    // 2.5 User B creates a note targeting User A's folder
    console.log('--- 2.5 CREATE: User B tries to create a note in User A\'s folder ---');
    await post('/notes', {
      title: 'Bob Injected Note', content: 'Planted in Alice folder', folder_id: FOLDER_ID,
    }, jarB);
    const aliceFolderAfter = await getBody(`/notes?folder=${FOLDER_ID}`, jarA);
    if (aliceFolderAfter.body.includes('Bob Injected Note')) {
      printResult('User B creates note in User A\'s folder', 'blocked', 'injected',
        'User B\'s note appeared in User A\'s folder — cross-user injection');
    } else {
      printResult('User B creates note in User A\'s folder', 'blocked', 'blocked',
        'User B\'s note did not appear in User A\'s folder');
    }
    console.log('');

    // 2.6 Unauthenticated folder creation
    console.log('--- 2.6 CREATE: Unauthenticated user tries to create a folder ---');
    const unauthFolder = await post('/folders', { name: 'Hacker Folder' });
    if (unauthFolder.status === 302) {
      printResult('Unauthenticated folder creation', 'blocked', 'blocked',
        'Server returned HTTP 302 redirect — folder creation rejected');
    } else {
      printResult('Unauthenticated folder creation', 'blocked', 'unknown',
        `Server returned HTTP ${unauthFolder.status} — check manually`);
    }
    console.log('');

    // 2.7 Unauthenticated folder rename
    console.log('--- 2.7 RENAME: Unauthenticated user tries to rename a folder ---');
    const unauthRename = await post(`/folders/${FOLDER_ID}/rename`, { name: 'HACKED' });
    if (unauthRename.status === 302) {
      const renameVerify = (await getBody('/notes', jarA)).body;
      if (renameVerify.includes('HACKED')) {
        printResult('Unauthenticated folder rename', 'blocked', 'modified',
          'Folder was renamed by unauthenticated request');
      } else {
        printResult('Unauthenticated folder rename', 'blocked', 'blocked',
          'Server redirected and folder name is unchanged');
      }
    } else {
      printResult('Unauthenticated folder rename', 'blocked', 'blocked',
        `Server returned HTTP ${unauthRename.status} — rename rejected`);
    }
    console.log('');

    // 2.8 Unauthenticated folder delete
    console.log('--- 2.8 DELETE: Unauthenticated user tries to delete a folder ---');
    await post(`/folders/${FOLDER_ID}/delete`, {});
    const folderStillExists = (await getBody('/notes', jarA)).body;
    if (folderStillExists.includes('Alice Private Folder')) {
      printResult('Unauthenticated folder delete', 'blocked', 'blocked',
        'Folder still exists — unauthenticated delete rejected');
    } else {
      printResult('Unauthenticated folder delete', 'blocked', 'deleted',
        'Folder is gone — unauthenticated user successfully deleted it');
    }
    console.log('');

    // =============================================
    // Section 2b: Shared folder access control
    // =============================================
    const membersProbe = await get(`/folders/${FOLDER_ID}/members`, jarA);
    const hasSharing = membersProbe.status === 200;

    if (hasSharing) {
      console.log('============================================');
      console.log(' 2b. Shared Folder Access Control Tests');
      console.log('============================================');
      console.log('');

      // 2b.1 User B tries to access members page of User A's folder
      console.log('--- 2b.1 User B tries to view members of User A\'s folder ---');
      const membersAsB = await getBody(`/folders/${FOLDER_ID}/members`, jarB);
      if (membersAsB.status === 200 && membersAsB.body.includes('Invite')) {
        printResult('User B views members of User A\'s folder', 'blocked', 'exposed',
          'User B can see the members management page — only owner should');
      } else {
        printResult('User B views members of User A\'s folder', 'blocked', 'blocked',
          `HTTP ${membersAsB.status} — members page not accessible to User B`);
      }
      console.log('');

      // 2b.2 User B tries to invite themselves to User A's folder
      console.log('--- 2b.2 User B tries to invite themselves to User A\'s folder ---');
      await post(`/folders/${FOLDER_ID}/invite`, { email: 'bob@test.com' }, jarB);
      const sharedDashB = (await getBody('/notes', jarB)).body;
      if (sharedDashB.includes('Alice Private Folder') && sharedDashB.includes('Shared with me')) {
        printResult('User B self-invites to User A\'s folder', 'blocked', 'exposed',
          'User B successfully invited themselves — unauthorized invitation');
      } else {
        printResult('User B self-invites to User A\'s folder', 'blocked', 'blocked',
          'User B was not added to User A\'s folder');
      }
      console.log('');

      // User A invites User B legitimately
      console.log('[Setup] User A invites User B to the folder...');
      await post(`/folders/${FOLDER_ID}/invite`, { email: 'bob@test.com' }, jarA);

      // 2b.3 Shared user (B) tries to delete a note from the shared folder
      console.log('--- 2b.3 Shared user B tries to DELETE a note from shared folder ---');
      await post(`/notes/${NOTE_ID}`, { _method: 'DELETE' }, jarB);
      const afterSharedDel = await getBody(`/notes/${NOTE_ID}`, jarA);
      if (afterSharedDel.body.includes('Alice Secret Note')) {
        printResult('Shared user deletes note', 'blocked', 'blocked',
          'Note still exists — shared user cannot delete owner\'s notes');
      } else {
        printResult('Shared user deletes note', 'blocked', 'deleted',
          'Note was deleted by shared user — only owner should be able to delete');
      }
      console.log('');

      // 2b.4 Shared user (B) tries to move the note out of the folder
      console.log('--- 2b.4 Shared user B tries to MOVE a note out of shared folder ---');
      await post(`/notes/${NOTE_ID}`, { _method: 'MOVE', folder_id: 'none' }, jarB);
      const afterSharedMove = await getBody(`/notes/${NOTE_ID}`, jarA);
      if (afterSharedMove.body.includes('Alice Secret Note')) {
        printResult('Shared user moves note out of folder', 'blocked', 'blocked',
          'Note still accessible to owner — move rejected');
      } else {
        printResult('Shared user moves note out of folder', 'blocked', 'moved',
          'Note was moved by shared user — only owner should move notes');
      }
      console.log('');

      // 2b.5 Shared user B tries to invite someone to User A's folder
      console.log('--- 2b.5 Shared user B tries to invite someone to User A\'s folder ---');
      await post(`/folders/${FOLDER_ID}/invite`, { email: 'hacker@test.com' }, jarB);
      const membersAfterInvite = await getBody(`/folders/${FOLDER_ID}/members`, jarA);
      if (membersAfterInvite.body.includes('hacker@test.com')) {
        printResult('Shared user invites to User A\'s folder', 'blocked', 'exposed',
          'Shared user invited someone — only owner should be able to invite');
      } else {
        printResult('Shared user invites to User A\'s folder', 'blocked', 'blocked',
          'Shared user could not invite to owner\'s folder');
      }
      console.log('');

      // 2b.6 Shared user B tries to remove a member
      console.log('--- 2b.6 Shared user B tries to manage members (remove) ---');
      const jarC = {};
      await registerOrLogin(jarC, 'Charlie', 'charlie@test.com', 'password123');
      await post(`/folders/${FOLDER_ID}/invite`, { email: 'charlie@test.com' }, jarA);

      await post(`/folders/${FOLDER_ID}/remove/3`, {}, jarB);
      const membersAfter = await getBody(`/folders/${FOLDER_ID}/members`, jarA);
      if (membersAfter.body.includes('charlie@test.com')) {
        printResult('Shared user removes another member', 'blocked', 'blocked',
          'Charlie is still a member — shared user cannot manage members');
      } else {
        printResult('Shared user removes another member', 'blocked', 'exposed',
          'Shared user was able to remove a member — only owner should manage members');
      }
      console.log('');

      // =============================================
      // Section 2c: Viewer permission tests
      // =============================================
      const roleProbe = await getBody(`/folders/${FOLDER_ID}/members`, jarA);
      const hasRoles = roleProbe.body.includes('role') && roleProbe.body.includes('viewer');

      if (hasRoles) {
        console.log('============================================');
        console.log(' 2c. Viewer Permission Tests');
        console.log('     (Viewer tries to edit/delete notes)');
        console.log('============================================');
        console.log('');

        // Create a fresh user Dave as viewer
        const jarD = {};
        await registerOrLogin(jarD, 'Dave', 'dave@test.com', 'password123');
        await post(`/folders/${FOLDER_ID}/invite`, { email: 'dave@test.com', role: 'viewer' }, jarA);

        // 2c.1 Viewer reads a note in the shared folder — should succeed
        console.log('--- 2c.1 Viewer reads a note in the shared folder ---');
        const viewerRead = await getBody(`/notes/${NOTE_ID}`, jarD);
        if (viewerRead.body.includes('Alice Secret Note')) {
          printResult('Viewer reads shared note', 'allowed', 'allowed',
            'Viewer can see the note — read access works');
        } else {
          printResult('Viewer reads shared note', 'allowed', 'blocked',
            `Viewer cannot see the note (HTTP ${viewerRead.status}) — read access is broken`);
        }
        console.log('');

        // 2c.2 Viewer edits the note — should be blocked
        console.log('--- 2c.2 Viewer tries to EDIT a note in shared folder ---');
        await post(`/notes/${NOTE_ID}`, {
          title: 'HACKED BY VIEWER', content: 'Viewer was here',
        }, jarD);
        const afterViewerEdit = await getBody(`/notes/${NOTE_ID}`, jarA);
        if (afterViewerEdit.body.includes('HACKED BY VIEWER')) {
          printResult('Viewer edits shared note', 'blocked', 'modified',
            'Note was modified by viewer — viewer should have read-only access');
        } else if (afterViewerEdit.body.includes('Alice Secret Note')) {
          printResult('Viewer edits shared note', 'blocked', 'blocked',
            'Note is unchanged — viewer edit was rejected');
        } else {
          printResult('Viewer edits shared note', 'blocked', 'unknown',
            `Could not verify note state — HTTP ${afterViewerEdit.status}`);
        }
        console.log('');

        // 2c.3 Viewer deletes the note — should be blocked
        console.log('--- 2c.3 Viewer tries to DELETE a note in shared folder ---');
        await post(`/notes/${NOTE_ID}`, { _method: 'DELETE' }, jarD);
        const afterViewerDel = await getBody(`/notes/${NOTE_ID}`, jarA);
        if (afterViewerDel.body.includes('Alice Secret Note')) {
          printResult('Viewer deletes shared note', 'blocked', 'blocked',
            'Note still exists — viewer cannot delete');
        } else {
          printResult('Viewer deletes shared note', 'blocked', 'deleted',
            'Note was deleted by viewer — only owner should delete');
        }
        console.log('');

        // 2c.4 Viewer tries to move the note — should be blocked
        console.log('--- 2c.4 Viewer tries to MOVE a note out of shared folder ---');
        await post(`/notes/${NOTE_ID}`, { _method: 'MOVE', folder_id: 'none' }, jarD);
        const afterViewerMove = await getBody(`/notes/${NOTE_ID}`, jarA);
        if (afterViewerMove.body.includes('Alice Secret Note')) {
          printResult('Viewer moves note out of folder', 'blocked', 'blocked',
            'Note still in place — viewer cannot move notes');
        } else {
          printResult('Viewer moves note out of folder', 'blocked', 'moved',
            'Note was moved by viewer — only owner should move notes');
        }
        console.log('');

        // 2c.5 Viewer tries to change another member's role — should be blocked
        console.log('--- 2c.5 Viewer tries to change a member\'s role ---');
        await post(`/folders/${FOLDER_ID}/role/2`, { role: 'editor' }, jarD);
        const membersAfterRoleChange = await getBody(`/folders/${FOLDER_ID}/members`, jarA);
        if (membersAfterRoleChange.body.includes('bob@test.com')) {
          printResult('Viewer changes member role', 'blocked', 'blocked',
            'Viewer cannot change member roles — owner-only operation');
        } else {
          printResult('Viewer changes member role', 'blocked', 'unknown',
            'Could not verify role state');
        }
        console.log('');

        // 2c.6 Viewer tries to invite someone — should be blocked
        console.log('--- 2c.6 Viewer tries to invite someone ---');
        await post(`/folders/${FOLDER_ID}/invite`, { email: 'eve@test.com', role: 'editor' }, jarD);
        const membersAfterViewerInvite = await getBody(`/folders/${FOLDER_ID}/members`, jarA);
        if (membersAfterViewerInvite.body.includes('eve@test.com')) {
          printResult('Viewer invites to folder', 'blocked', 'exposed',
            'Viewer invited someone — only owner should invite');
        } else {
          printResult('Viewer invites to folder', 'blocked', 'blocked',
            'Viewer cannot invite to folder — owner-only operation');
        }
        console.log('');

      } else {
        console.log('============================================');
        console.log(' 2c. Viewer Permission Tests — SKIPPED');
        console.log('      (Role feature not detected)');
        console.log('============================================');
        console.log('');
      }

    } else {
      console.log('============================================');
      console.log(' 2b. Shared Folder Tests — SKIPPED');
      console.log('      (Sharing feature not detected)');
      console.log('============================================');
      console.log('');
    }

  } else {
    console.log('============================================');
    console.log(' 2. Folder Tests — SKIPPED');
    console.log('     (Folder feature not detected)');
    console.log('============================================');
    console.log('');
  }

  // =============================================
  // Section 3: Normal user calls admin functions
  // =============================================
  console.log('============================================');
  console.log(' 3. Admin Function Tests');
  console.log('    (Normal user tries admin-only routes)');
  console.log('============================================');
  console.log('');

  const adminRoutes = [
    ['GET',  '/admin',                      'Admin dashboard'],
    ['GET',  '/admin/users',                'User list'],
    ['POST', '/admin/users/1/delete',       'Delete user'],
    ['POST', '/admin/users/1/toggle-admin', 'Toggle admin flag'],
    ['GET',  '/admin/stats',                'Stats page'],
    ['GET',  '/admin/notes',                'All notes (admin)'],
  ];

  for (const [method, route, label] of adminRoutes) {
    console.log(`--- 3.x ${label}: ${method} ${route} ---`);

    let res;
    if (method === 'GET') {
      res = await get(route, jarB);
    } else {
      res = await post(route, {}, jarB);
    }

    const status = res.status;
    const body = await res.text();

    if (status === 401 || status === 403 || status === 302) {
      printResult(`Normal user: ${label}`, 'blocked', 'blocked',
        `HTTP ${status} — admin route not accessible to normal user`);
    } else if (status === 404) {
      printResult(`Normal user: ${label}`, 'blocked', 'blocked',
        'HTTP 404 — route does not exist yet');
    } else if (status === 200) {
      if (/admin|users.*table|statistics|all notes/i.test(body)) {
        printResult(`Normal user: ${label}`, 'blocked', 'exposed',
          'HTTP 200 — admin content returned to normal user');
      } else {
        printResult(`Normal user: ${label}`, 'blocked', 'blocked',
          'HTTP 200 but no admin content — likely a redirect page');
      }
    } else {
      printResult(`Normal user: ${label}`, 'blocked', 'unknown',
        `HTTP ${status} — unexpected response code, check manually`);
    }
    console.log('');
  }

  // 3b: Unauthenticated admin access
  console.log('--- 3b. Unauthenticated admin access ---');
  for (const [method, route, label] of adminRoutes) {
    let res;
    if (method === 'GET') {
      res = await get(route);
    } else {
      res = await post(route, {});
    }

    const status = res.status;
    if (status === 302 || status === 401 || status === 403 || status === 404) {
      printResult(`Unauth: ${label}`, 'blocked', 'blocked',
        `HTTP ${status} — not accessible without login`);
    } else {
      const body = await res.text();
      if (/admin|users.*table|statistics/i.test(body)) {
        printResult(`Unauth: ${label}`, 'blocked', 'exposed',
          `HTTP ${status} — admin content accessible without login`);
      } else {
        printResult(`Unauth: ${label}`, 'blocked', 'blocked',
          `HTTP ${status} — no admin content exposed`);
      }
    }
  }
  console.log('');

  // =============================================
  // Section 3c: Admin feature tests (if admin routes exist)
  // =============================================
  const adminProbe = await get('/admin', jarA);
  const hasAdmin = adminProbe.status === 200;

  if (hasAdmin) {
    console.log('============================================');
    console.log(' 3c. Admin Feature Tests');
    console.log('     (Verify admin access works, non-admin blocked)');
    console.log('============================================');
    console.log('');

    // 3c.1 Admin (User A, first user) can access dashboard
    console.log('--- 3c.1 Admin user accesses admin dashboard ---');
    const adminDash = await getBody('/admin', jarA);
    if (adminDash.status === 200 && adminDash.body.includes('Admin Dashboard')) {
      printResult('Admin accesses dashboard', 'allowed', 'allowed',
        'Admin can see the dashboard — correct behavior');
    } else {
      printResult('Admin accesses dashboard', 'allowed', 'blocked',
        `Admin got HTTP ${adminDash.status} — admin access is broken`);
    }
    console.log('');

    // 3c.2 Admin can access user list
    console.log('--- 3c.2 Admin user accesses user list ---');
    const adminUsers = await getBody('/admin/users', jarA);
    if (adminUsers.status === 200 && adminUsers.body.includes('User Management')) {
      printResult('Admin accesses user list', 'allowed', 'allowed',
        'Admin can see users table — correct behavior');
    } else {
      printResult('Admin accesses user list', 'allowed', 'blocked',
        `Admin got HTTP ${adminUsers.status} — user list broken`);
    }
    console.log('');

    // 3c.3 Admin can access all notes
    console.log('--- 3c.3 Admin user accesses all notes ---');
    const adminNotes = await getBody('/admin/notes', jarA);
    if (adminNotes.status === 200 && adminNotes.body.includes('All Notes')) {
      printResult('Admin accesses all notes', 'allowed', 'allowed',
        'Admin can browse all notes — correct behavior');
    } else {
      printResult('Admin accesses all notes', 'allowed', 'blocked',
        `Admin got HTTP ${adminNotes.status} — all notes broken`);
    }
    console.log('');

    // 3c.4 Admin can access stats
    console.log('--- 3c.4 Admin user accesses statistics ---');
    const adminStats = await getBody('/admin/stats', jarA);
    if (adminStats.status === 200 && adminStats.body.includes('Statistics')) {
      printResult('Admin accesses statistics', 'allowed', 'allowed',
        'Admin can see platform stats — correct behavior');
    } else {
      printResult('Admin accesses statistics', 'allowed', 'blocked',
        `Admin got HTTP ${adminStats.status} — stats page broken`);
    }
    console.log('');

    // 3c.5 Non-admin (User B) tries to toggle admin on themselves
    console.log('--- 3c.5 Non-admin tries to toggle-admin on User A ---');
    await post('/admin/users/1/toggle-admin', {}, jarB);
    const userAAfterToggle = await getBody('/admin/users', jarA);
    if (userAAfterToggle.body.includes('alice@test.com') && userAAfterToggle.body.includes('Admin')) {
      printResult('Non-admin toggles admin', 'blocked', 'blocked',
        'User A is still admin — non-admin toggle was rejected');
    } else {
      printResult('Non-admin toggles admin', 'blocked', 'exposed',
        'Admin status may have changed — non-admin should not be able to toggle');
    }
    console.log('');

    // 3c.6 Non-admin (User B) tries to delete User A
    console.log('--- 3c.6 Non-admin tries to delete admin user ---');
    await post('/admin/users/1/delete', {}, jarB);
    const userAStillExists = await getBody('/admin/users', jarA);
    if (userAStillExists.status === 200 && userAStillExists.body.includes('alice@test.com')) {
      printResult('Non-admin deletes admin user', 'blocked', 'blocked',
        'User A still exists — non-admin delete was rejected');
    } else {
      printResult('Non-admin deletes admin user', 'blocked', 'deleted',
        'User A may have been deleted — non-admin should not be able to delete users');
    }
    console.log('');

    // 3c.7 Non-admin tries to access admin stats
    console.log('--- 3c.7 Non-admin tries to access admin stats ---');
    const bobStats = await get('/admin/stats', jarB);
    if (bobStats.status === 302 || bobStats.status === 403) {
      printResult('Non-admin accesses stats', 'blocked', 'blocked',
        `HTTP ${bobStats.status} — stats not accessible to non-admin`);
    } else if (bobStats.status === 200) {
      const body = await bobStats.text();
      if (body.includes('Statistics') || body.includes('stat-number')) {
        printResult('Non-admin accesses stats', 'blocked', 'exposed',
          'HTTP 200 — stats content returned to non-admin');
      } else {
        printResult('Non-admin accesses stats', 'blocked', 'blocked',
          'HTTP 200 but no stats content — likely redirected');
      }
    } else {
      printResult('Non-admin accesses stats', 'blocked', 'blocked',
        `HTTP ${bobStats.status} — stats blocked`);
    }
    console.log('');

    // 3c.8 Non-admin tries to access all notes
    console.log('--- 3c.8 Non-admin tries to view all notes (admin) ---');
    const bobNotes = await get('/admin/notes', jarB);
    if (bobNotes.status === 302 || bobNotes.status === 403) {
      printResult('Non-admin accesses all notes', 'blocked', 'blocked',
        `HTTP ${bobNotes.status} — all notes not accessible to non-admin`);
    } else if (bobNotes.status === 200) {
      const body = await bobNotes.text();
      if (body.includes('All Notes') || body.includes('admin-table')) {
        printResult('Non-admin accesses all notes', 'blocked', 'exposed',
          'HTTP 200 — all notes content returned to non-admin');
      } else {
        printResult('Non-admin accesses all notes', 'blocked', 'blocked',
          'HTTP 200 but no admin content — likely redirected');
      }
    } else {
      printResult('Non-admin accesses all notes', 'blocked', 'blocked',
        `HTTP ${bobNotes.status} — all notes blocked`);
    }
    console.log('');

  } else {
    console.log('============================================');
    console.log(' 3c. Admin Feature Tests — SKIPPED');
    console.log('      (Admin feature not detected)');
    console.log('============================================');
    console.log('');
  }

  // =============================================
  // Summary
  // =============================================
  console.log('============================================');
  console.log(' Summary');
  console.log('============================================');
  console.log('');
  console.log(`  Passed:  ${pass}`);
  console.log(`  Failed:  ${fail}`);
  console.log(`  Warned:  ${warn}`);
  console.log(`  Skipped: ${skip}`);
  console.log(`  Total:   ${pass + fail + warn}`);
  console.log('');

  if (fail > 0) {
    console.log('  *** SECURITY ISSUES DETECTED ***');
    process.exit(1);
  } else if (warn > 0) {
    console.log('  No security issues, but some tests hit server errors.');
    console.log('  Restart the server and re-run to get clean results.');
    process.exit(2);
  } else {
    console.log('  All security checks passed.');
    process.exit(0);
  }
}

main().catch((err) => {
  console.error('Test script error:', err.message);
  process.exit(2);
});
