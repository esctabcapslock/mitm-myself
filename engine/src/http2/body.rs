//! Request and response bodies that count what passes through them.
use super::{Active, Totals};
use crate::request::Budget;
use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::{
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

/// The request body sent to the origin: the buffered start, then any streamed rest.
pub(super) struct Outgoing {
    start: Option<Bytes>,
    rest: Option<Incoming>,
    length: Option<u64>,
    sent: Rc<Totals>,
    _budget: Budget,
}

impl Outgoing {
    pub(super) fn new(
        start: Bytes,
        rest: Option<Incoming>,
        length: Option<u64>,
        budget: Budget,
        totals: &Rc<Totals>,
    ) -> Self {
        Self {
            start: (!start.is_empty()).then_some(start),
            rest,
            length,
            sent: totals.clone(),
            _budget: budget,
        }
    }
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if let Some(start) = this.start.take() {
            this.sent
                .sent
                .set(this.sent.sent.get() + start.len() as u64);
            return Poll::Ready(Some(Ok(Frame::data(start))));
        }
        let Some(rest) = &mut this.rest else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(rest).poll_frame(context);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.sent.sent.set(this.sent.sent.get() + data.len() as u64);
                }
            }
            Poll::Ready(None) => this.rest = None,
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.start.is_none() && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let start = self.start.as_ref().map_or(0, |start| start.len() as u64);
        match (&self.rest, self.length) {
            (None, _) => SizeHint::with_exact(start),
            (Some(_), Some(length)) => SizeHint::with_exact(length),
            (Some(_), None) => SizeHint::default(),
        }
    }
}

/// The origin's response body, counted as it is relayed.
pub(super) struct Counted {
    pub(super) inner: Option<Incoming>,
    pub(super) received: Option<Rc<Totals>>,
    /// Keeps the stream active until hyper drops the body.
    pub(super) _active: Option<Active>,
}

impl Body for Counted {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let Some(inner) = &mut this.inner else {
            return Poll::Ready(None);
        };
        let polled = Pin::new(inner).poll_frame(context);
        if let (Poll::Ready(Some(Ok(frame))), Some(totals)) = (&polled, &this.received) {
            if let Some(data) = frame.data_ref() {
                totals
                    .received
                    .set(totals.received.get() + data.len() as u64);
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}
