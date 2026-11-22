package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"k8s.io/client-go/util/workqueue"
)

const (
	defaultWorkers     = 2
	syncPollInterval   = 5 * time.Millisecond
	workqueueQueueName = "openclaw"
)

// ControllerConfig configures a workqueue-backed OpenClaw Controller.
type ControllerConfig struct {
	Workers    int
	Reconciler *Reconciler
	Watcher    Watcher
	Queue      workqueue.TypedRateLimitingInterface[Request]
	Logger     *slog.Logger
}

// Controller watches OpenClaw resources and dispatches reconciliation requests
// across a configurable pool of rate-limited worker goroutines.
type Controller struct {
	workers    int
	reconciler *Reconciler
	watcher    Watcher
	queue      workqueue.TypedRateLimitingInterface[Request]
	logger     *slog.Logger
}

// NewController constructs a Controller from cfg after validating required fields.
func NewController(cfg ControllerConfig) (*Controller, error) {
	if cfg.Reconciler == nil {
		return nil, errors.New("controller reconciler is required")
	}
	if cfg.Watcher == nil {
		return nil, errors.New("controller watcher is required")
	}
	workers := cfg.Workers
	if workers == 0 {
		workers = defaultWorkers
	}
	if workers < 1 {
		return nil, fmt.Errorf("controller workers must be >= 1, got %d", workers)
	}
	queue := cfg.Queue
	if queue == nil {
		queue = workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[Request](),
			workqueue.TypedRateLimitingQueueConfig[Request]{Name: workqueueQueueName},
		)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Controller{
		workers:    workers,
		reconciler: cfg.Reconciler,
		watcher:    cfg.Watcher,
		queue:      queue,
		logger:     logger,
	}, nil
}

// Ready reports whether the controller's watch cache has completed initial sync.
func (c *Controller) Ready() bool {
	if c == nil || c.watcher == nil {
		return false
	}
	return c.watcher.HasSynced()
}

// Run starts the resource watcher and worker pool and blocks until ctx is
// cancelled or the watcher fails.
func (c *Controller) Run(ctx context.Context) error {
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	watchErrCh := make(chan error, 1)
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		watchErrCh <- c.watcher.Start(watchCtx, c.enqueueWatchEvent)
	}()

	if err := c.waitForSync(watchCtx, watchErrCh); err != nil {
		cancelWatch()
		c.queue.ShutDown()
		watchWG.Wait()
		return err
	}

	var workerWG sync.WaitGroup
	for i := 0; i < c.workers; i++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for c.processNextWorkItem(watchCtx) {
			}
		}()
	}

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-watchErrCh:
		if err != nil && ctx.Err() == nil {
			runErr = err
		}
		cancelWatch()
	}

	c.queue.ShutDownWithDrain()
	workerWG.Wait()
	watchWG.Wait()

	return runErr
}

func (c *Controller) waitForSync(ctx context.Context, watchErrCh <-chan error) error {
	if c.watcher.HasSynced() {
		return nil
	}
	ticker := time.NewTicker(syncPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-watchErrCh:
			if err != nil {
				return err
			}
			return errors.New("watcher stopped before initial cache sync")
		case <-ticker.C:
			if c.watcher.HasSynced() {
				return nil
			}
		}
	}
}

func (c *Controller) enqueueWatchEvent(ev WatchEvent) {
	if ev.Object == nil || ev.Object.Name == "" {
		return
	}
	c.queue.Add(Request{
		Namespace: ev.Object.Namespace,
		Name:      ev.Object.Name,
	})
}

func (c *Controller) processNextWorkItem(ctx context.Context) bool {
	req, shutdown := c.queue.Get()
	if shutdown {
		return false
	}
	defer c.queue.Done(req)

	res, err := c.reconciler.Reconcile(ctx, req)
	if err != nil {
		c.logger.Error("reconcile failed", "request", req.String(), "error", err)
		c.queue.AddRateLimited(req)
		return true
	}

	c.queue.Forget(req)
	if res.RequeueAfter > 0 {
		c.queue.AddAfter(req, res.RequeueAfter)
	} else if res.Requeue {
		c.queue.AddRateLimited(req)
	}
	return true
}
