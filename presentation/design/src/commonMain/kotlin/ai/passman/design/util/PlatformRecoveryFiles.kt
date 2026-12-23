package ai.passman.design.util

/** Whether the recovery files live where only the app can reach them, so they are lost with the device. */
expect val recoveryFilesAreAppPrivate: Boolean
