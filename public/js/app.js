function deleteNote(noteId) {
  if (!confirm('Are you sure you want to delete this note?')) {
    return;
  }

  var form = document.getElementById('delete-form');
  form.action = '/notes/' + noteId;
  form.submit();
}

function showRenameFolder(folderId, currentName) {
  var container = document.getElementById('rename-folder-form');
  var input = document.getElementById('rename-folder-input');
  var form = container.querySelector('form');
  form.action = '/folders/' + folderId + '/rename';
  input.value = currentName;
  container.style.display = 'block';
  input.focus();
}

function hideRenameFolder() {
  document.getElementById('rename-folder-form').style.display = 'none';
}
