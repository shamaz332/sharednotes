function deleteNote(noteId) {
  if (!confirm('Are you sure you want to delete this note?')) {
    return;
  }

  var form = document.getElementById('delete-form');
  form.action = '/notes/' + noteId;
  form.submit();
}
