/*
Copyright (C) Namecoin developers

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package contrasub

import (
	"encoding/gob"
	"errors"
	"io"
	"os"
	"os/exec"

	"github.com/namecoin/ncasn"
)

type pollingResult struct {
	Zone  *ncasn.Zone
	Error error
}

func processExited(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed)
}

func poll(stdout io.Reader, zone ncasn.Zone, channel chan pollingResult) {
	decoder := gob.NewDecoder(stdout)

	var nonce []byte

	err := decoder.Decode(&nonce)
	if err != nil {
		if !processExited(err) {
			channel <- pollingResult{Error: err}
		}

		return
	}

	records := []ncasn.HiddenDomainRecord{}

	err = decoder.Decode(&records)
	if err != nil {
		if !processExited(err) {
			channel <- pollingResult{Error: err}
		}

		return
	}

	zone.Nonce = nonce
	zone.Records.Hidden = records

	channel <- pollingResult{Zone: &zone}
}

func cleanupChildren(handles []*exec.Cmd) error {
	var retErr error

	for _, handle := range handles {
		err := handle.Process.Kill()
		if err != nil {
			retErr = err
		}

		err = handle.Wait() // Cleanup
		if err != nil {
			retErr = err
		}
	}

	return retErr
}

func spawnSubprocesses(zone ncasn.Zone, subCount int, threads int, path string) (*ncasn.Zone, error) {
	handles := make([]*exec.Cmd, 0, threads)
	channel := make(chan pollingResult)

	for range threads {
		cmd := exec.Command(path)
		cmd.Stderr = os.Stderr

		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}

		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}

		err = cmd.Start()
		if err != nil {
			return nil, err
		}

		encoder := gob.NewEncoder(stdin)

		err = encoder.Encode(subCount)
		if err != nil {
			return nil, err
		}

		err = encoder.Encode(zone.Records.Hidden)
		if err != nil {
			return nil, err
		}

		go poll(stdout, zone, channel)

		handles = append(handles, cmd)
	}

	ret := <-channel

	err := cleanupChildren(handles)

	if ret.Error != nil {
		return nil, ret.Error
	}

	if err != nil {
		return nil, err
	}

	return ret.Zone, nil
}
