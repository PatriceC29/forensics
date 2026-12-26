// An error this application words itself, for the user: `String(e)`, which every window
// shows, gives its text alone (an `Error`'s begins with "Error: ").
export class Told extends Error {
  override toString() {
    return this.message
  }
}
