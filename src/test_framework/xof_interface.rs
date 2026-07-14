
use crate::errors::UnknownCryptoError;

pub trait TestableXofContext {
    
    fn reset(&mut self) -> Result<(), UnknownCryptoError>;

    fn absorb(&mut self, input: &[u8]) -> Result<(), UnknownCryptoError>;

    fn squeeze(&mut self, dest: &mut [u8]) -> Result<(), UnknownCryptoError>;

    fn compare_states(state_1: &Self, state_2: &Self);
}

#[allow(dead_code)] 

pub struct XofContextConsistencyTester<T> {
    
    _initial_context: T,
    blocksize: usize,
}

impl<T> XofContextConsistencyTester<T>
where
    T: TestableXofContext + Clone,
{
    
    pub fn new(streaming_context: T, blocksize: usize) -> Self { panic!("STUB: not implemented") }

    const DEFAULT_INPUT: [u8; 37] = [255u8; 37];

    #[cfg(feature = "safe_api")]
    
    pub fn run_all_tests_property(&self, data: &[u8]) { panic!("STUB: not implemented") }

    #[cfg(feature = "safe_api")]
    
    pub fn run_all_tests(&self) { panic!("STUB: not implemented") }

    #[cfg(not(feature = "safe_api"))]
    
    pub fn run_all_tests(&self) { panic!("STUB: not implemented") }

    fn consistency(&self, data: &[u8]) { panic!("STUB: not implemented") }

    fn produces_same_state(&self, data: &[u8]) { panic!("STUB: not implemented") }

    #[cfg(feature = "safe_api")]
    
    fn incremental_processing_with_leftover(&self) { panic!("STUB: not implemented") }

    #[cfg(feature = "safe_api")]
    
    fn incremental_squeezing_with_leftover(&self) { panic!("STUB: not implemented") }

    fn double_finalize_with_reset_no_update_ok(&self, data: &[u8]) { panic!("STUB: not implemented") }

    fn double_finalize_with_reset_ok(&self, data: &[u8]) { panic!("STUB: not implemented") }

    fn update_after_finalize_err(&self, data: &[u8]) { panic!("STUB: not implemented") }

    fn double_reset_ok(&self) { panic!("STUB: not implemented") }

    fn immediate_finalize(&self) { panic!("STUB: not implemented") }
}
