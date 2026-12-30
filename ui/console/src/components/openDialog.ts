/**
 * Opens a dialog from the item of a menu, which cannot name it in
 * `commandFor` as a button does.
 *
 * @param id - The `id` of the dialog.
 *
 * @example
 * <MenuItem action={() => openDialog('delete-user')}>Delete</MenuItem>
 */
export async function openDialog(id: string) {
  const dialog = document.getElementById(id)

  if (dialog instanceof HTMLDialogElement) {
    dialog.showModal()
  }
}
