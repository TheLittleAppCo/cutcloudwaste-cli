"""Tests for pricing estimator."""

import pytest
from src.utils.pricing import PricingEstimator


class TestPricingEstimator:
    """Tests for PricingEstimator class."""
    
    def test_ec2_hourly_rate_known_type(self):
        """Test EC2 hourly rate for known instance type."""
        rate = PricingEstimator.get_ec2_hourly_rate('t3.micro')
        assert rate == 0.0104
    
    def test_ec2_hourly_rate_unknown_type(self):
        """Test EC2 hourly rate for unknown instance type."""
        rate = PricingEstimator.get_ec2_hourly_rate('unknown.type')
        assert rate == 0.10  # Default
    
    def test_ec2_monthly_rate(self):
        """Test EC2 monthly rate calculation."""
        monthly = PricingEstimator.get_ec2_monthly_rate('t3.micro')
        expected = 0.0104 * 730
        assert monthly == expected
    
    def test_ebs_monthly_rate(self):
        """Test EBS monthly rate calculation."""
        rate = PricingEstimator.get_ebs_monthly_rate('gp2', 100)
        assert rate == 10.0  # $0.10/GB * 100GB
    
    def test_gp2_to_gp3_savings(self):
        """Test gp2 to gp3 savings calculation."""
        savings = PricingEstimator.get_gp2_to_gp3_savings(100)
        expected = (0.10 - 0.08) * 100  # $2.00
        assert savings == expected
    
    def test_elastic_ip_monthly_rate(self):
        """Test Elastic IP monthly rate."""
        rate = PricingEstimator.get_elastic_ip_monthly_rate()
        assert rate == 0.005 * 730  # ~$3.65
    
    def test_is_previous_gen_ec2_true(self):
        """Test previous gen detection for old instance types."""
        assert PricingEstimator.is_previous_gen_ec2('t2.micro') is True
        assert PricingEstimator.is_previous_gen_ec2('m4.large') is True
        assert PricingEstimator.is_previous_gen_ec2('c3.xlarge') is True
    
    def test_is_previous_gen_ec2_false(self):
        """Test previous gen detection for current instance types."""
        assert PricingEstimator.is_previous_gen_ec2('t3.micro') is False
        assert PricingEstimator.is_previous_gen_ec2('m5.large') is False
        assert PricingEstimator.is_previous_gen_ec2('c5.xlarge') is False
    
    def test_is_previous_gen_rds_true(self):
        """Test previous gen detection for old RDS types."""
        assert PricingEstimator.is_previous_gen_rds('db.t2.micro') is True
        assert PricingEstimator.is_previous_gen_rds('db.m4.large') is True
    
    def test_is_previous_gen_rds_false(self):
        """Test previous gen detection for current RDS types."""
        assert PricingEstimator.is_previous_gen_rds('db.t3.micro') is False
        assert PricingEstimator.is_previous_gen_rds('db.m5.large') is False
    
    def test_rds_multi_az_doubles_cost(self):
        """Test that Multi-AZ doubles RDS cost."""
        single = PricingEstimator.get_rds_hourly_rate('db.t3.micro', multi_az=False)
        multi = PricingEstimator.get_rds_hourly_rate('db.t3.micro', multi_az=True)
        assert multi == single * 2
    
    def test_format_currency(self):
        """Test currency formatting."""
        assert PricingEstimator.format_currency(1234.56) == "$1,235"
        assert PricingEstimator.format_currency(99.99) == "$100"
        assert PricingEstimator.format_currency(5.55) == "$5.55"
        assert PricingEstimator.format_currency(0.0052) == "$0.0052"
