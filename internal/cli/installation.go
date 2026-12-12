package cli

import (
	"errors"
	"os"

	"github.com/szxypi/codex-auth/internal/codex"
)

// retainLiveInstallationID saves the live installation_id on the current
// signed-in account before switching away.
func (a *App) retainLiveInstallationID() bool {
	if a.Storage == nil {
		return false
	}
	installPath := a.Storage.InstallationFile()
	if installPath == "" {
		return false
	}
	liveID, err := codex.ReadInstallationID(installPath)
	if err != nil || liveID == "" {
		return false
	}

	var matchedID string
	if read, err := a.Storage.Read(); err == nil {
		if reg, err := a.Store.Load(); err == nil {
			if matched, _ := reg.Match(read.Raw); matched != nil {
				matchedID = matched.ID
			}
		}
	}
	if matchedID == "" {
		return false
	}

	storedID, err := a.Store.LoadInstallationID(matchedID)
	if err == nil && storedID != "" {
		return false
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, codex.ErrInvalidInstallationID) {
		return false
	}
	owner, err := a.Store.InstallationOwner(liveID)
	if err != nil {
		return false
	}
	if owner != "" && owner != matchedID {
		return false
	}
	if err := a.Store.SaveInstallationID(matchedID, liveID); err != nil {
		return false
	}
	return false
}

// ensureLiveInstallationID restores accountID's installation_id next to auth.json
// when an installation_id already exists on disk or in the store.
func (a *App) ensureLiveInstallationID(accountID string, claimLive bool) error {
	if a.Storage == nil {
		return nil
	}
	installPath := a.Storage.InstallationFile()
	if installPath == "" {
		return nil
	}

	liveID, liveErr := codex.ReadInstallationID(installPath)
	if liveErr != nil && !errors.Is(liveErr, os.ErrNotExist) && !errors.Is(liveErr, codex.ErrInvalidInstallationID) {
		return liveErr
	}

	storedID, err := a.Store.LoadInstallationID(accountID)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, codex.ErrInvalidInstallationID) {
		return err
	}

	if storedID == "" {
		if liveID == "" {
			// Neither stored nor live installation_id exists yet; let codex create one on demand.
			return nil
		}
		if claimLive {
			owner, ownerErr := a.Store.InstallationOwner(liveID)
			if ownerErr != nil {
				return ownerErr
			}
			if owner == "" || owner == accountID {
				storedID = liveID
			}
		}
		if storedID == "" {
			var mintErr error
			storedID, mintErr = codex.NewInstallationID()
			if mintErr != nil {
				return mintErr
			}
		}
		if err := a.Store.SaveInstallationID(accountID, storedID); err != nil {
			return err
		}
	}

	if liveID == storedID {
		return nil
	}
	return codex.WriteInstallationID(installPath, storedID)
}
